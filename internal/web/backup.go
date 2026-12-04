package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gripen/internal/api"
)

// --- encryption: AES-256-GCM in 64 KiB chunks (the STREAM construction) ---
//
// file  = magic | 7-byte random nonce prefix | chunk...
// chunk = GCM(plaintext ≤ 64 KiB), nonce = prefix | 4-byte counter | last flag
//
// Reordering, truncation or appending chunks fails authentication.

const (
	bkMagic = "GRIPENBK1\n"
	bkChunk = 64 << 10
)

func bkAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("backup key must be 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func bkNonce(prefix []byte, n uint32, last bool) []byte {
	nonce := make([]byte, 12)
	copy(nonce, prefix)
	binary.BigEndian.PutUint32(nonce[7:11], n)
	if last {
		nonce[11] = 1
	}
	return nonce
}

func encryptStream(key []byte, dst io.Writer, src io.Reader) error {
	aead, err := bkAEAD(key)
	if err != nil {
		return err
	}
	prefix := make([]byte, 7)
	rand.Read(prefix)
	if _, err := io.WriteString(dst, bkMagic); err != nil {
		return err
	}
	if _, err := dst.Write(prefix); err != nil {
		return err
	}
	cur, next := make([]byte, bkChunk), make([]byte, bkChunk)
	n, err := io.ReadFull(src, cur)
	out := make([]byte, 0, bkChunk+aead.Overhead())
	for ctr := uint32(0); ; ctr++ {
		if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
			return err
		}
		m := 0
		var err2 error
		if err == nil { // a full chunk: is there more?
			m, err2 = io.ReadFull(src, next)
		}
		last := err != nil || (m == 0 && err2 == io.EOF)
		if err2 != nil && err2 != io.EOF && err2 != io.ErrUnexpectedEOF {
			return err2
		}
		if ctr == ^uint32(0) {
			return errors.New("backup too large")
		}
		out = aead.Seal(out[:0], bkNonce(prefix, ctr, last), cur[:n], nil)
		if _, err := dst.Write(out); err != nil {
			return err
		}
		if last {
			return nil
		}
		cur, next, n, err = next, cur, m, err2
	}
}

func decryptStream(key []byte, dst io.Writer, src io.Reader) error {
	aead, err := bkAEAD(key)
	if err != nil {
		return err
	}
	head := make([]byte, len(bkMagic)+7)
	if _, err := io.ReadFull(src, head); err != nil || string(head[:len(bkMagic)]) != bkMagic {
		return errors.New("not a gripen encrypted backup")
	}
	prefix := head[len(bkMagic):]
	size := bkChunk + aead.Overhead()
	cur, next := make([]byte, size), make([]byte, size)
	n, err := io.ReadFull(src, cur)
	var plain []byte
	for ctr := uint32(0); ; ctr++ {
		if err != nil && err != io.ErrUnexpectedEOF {
			return errors.New("backup is truncated")
		}
		m := 0
		var err2 error
		if err == nil {
			m, err2 = io.ReadFull(src, next)
		}
		last := err != nil || (m == 0 && err2 == io.EOF)
		plain, err = aead.Open(plain[:0], bkNonce(prefix, ctr, last), cur[:n], nil)
		if err != nil {
			return errors.New("backup is corrupt, truncated or the key is wrong")
		}
		if _, err := dst.Write(plain); err != nil {
			return err
		}
		if last {
			return nil
		}
		cur, next, n, err = next, cur, m, err2
	}
}

// --- configuration ---

type BackupConfig struct {
	ClientID     string    `json:"client_id,omitempty"`
	ClientSecret string    `json:"client_secret,omitempty"`
	Refresh      string    `json:"refresh,omitempty"` // Google refresh token
	FolderID     string    `json:"folder_id,omitempty"`
	Key          string    `json:"key,omitempty"`  // base64 AES-256 key
	Hour         int       `json:"hour"`           // daily run, UTC
	Keep         int       `json:"keep,omitempty"` // backups kept per site
	LastRun      time.Time `json:"last_run,omitempty"`
	LastErr      string    `json:"last_err,omitempty"`
}

var reGoogleID = regexp.MustCompile(`^[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com$`)

func (s *Server) backupCfg() BackupConfig {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	return s.store.st.Backup
}

func (s *Server) setBackup(f func(*BackupConfig)) error {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	f(&s.store.st.Backup)
	return s.store.save()
}

// backupKey returns the encryption key, creating it on first use.
func (s *Server) backupKey() ([]byte, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if s.store.st.Backup.Key == "" {
		k := make([]byte, 32)
		rand.Read(k)
		s.store.st.Backup.Key = base64.StdEncoding.EncodeToString(k)
		if err := s.store.save(); err != nil {
			return nil, err
		}
	}
	return base64.StdEncoding.DecodeString(s.store.st.Backup.Key)
}

// --- Google Drive (drive.file scope: only files this app created) ---

const driveScope = "https://www.googleapis.com/auth/drive.file"

var gHTTP = &http.Client{Timeout: 2 * time.Minute}

type gToken struct {
	Access  string
	Expires time.Time
}

func (s *Server) googleForm(ctx context.Context, endpoint string, form url.Values, out any) error {
	req, _ := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := gHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(b, &e)
		if e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("google: %s", resp.Status)
	}
	return json.Unmarshal(b, out)
}

// startDeviceAuth begins Google's device flow: the admin opens a URL on
// any device and types a short code, so no redirect to this server is needed.
func (s *Server) startDeviceAuth(ctx context.Context) (code, verifyURL string, err error) {
	c := s.backupCfg()
	var dc struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
		URL        string `json:"verification_url"`
		Expires    int    `json:"expires_in"`
		Interval   int    `json:"interval"`
	}
	if err := s.googleForm(ctx, "https://oauth2.googleapis.com/device/code", url.Values{"client_id": {c.ClientID}, "scope": {driveScope}}, &dc); err != nil {
		return "", "", err
	}
	go func() {
		iv := time.Duration(max(dc.Interval, 5)) * time.Second
		for end := time.Now().Add(time.Duration(dc.Expires) * time.Second); time.Now().Before(end); time.Sleep(iv) {
			var tok struct {
				Refresh string `json:"refresh_token"`
			}
			err := s.googleForm(context.Background(), "https://oauth2.googleapis.com/token", url.Values{
				"client_id": {c.ClientID}, "client_secret": {c.ClientSecret}, "device_code": {dc.DeviceCode},
				"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}}, &tok)
			switch {
			case err == nil && tok.Refresh != "":
				s.setBackup(func(b *BackupConfig) { b.Refresh, b.FolderID, b.LastErr = tok.Refresh, "", "" })
				log.Printf("backups: Google Drive connected")
				return
			case err != nil && err.Error() == "slow_down":
				iv += 5 * time.Second
			case err != nil && err.Error() != "authorization_pending":
				s.setBackup(func(b *BackupConfig) { b.LastErr = "Google sign-in: " + err.Error() })
				return
			}
		}
	}()
	return dc.UserCode, dc.URL, nil
}

func (s *Server) driveToken(ctx context.Context) (string, error) {
	s.gtokMu.Lock()
	defer s.gtokMu.Unlock()
	if time.Until(s.gtok.Expires) > time.Minute {
		return s.gtok.Access, nil
	}
	c := s.backupCfg()
	if c.Refresh == "" {
		return "", errors.New("Google Drive isn't connected")
	}
	var tok struct {
		Access  string `json:"access_token"`
		Expires int    `json:"expires_in"`
	}
	if err := s.googleForm(ctx, "https://oauth2.googleapis.com/token", url.Values{
		"client_id": {c.ClientID}, "client_secret": {c.ClientSecret}, "refresh_token": {c.Refresh}, "grant_type": {"refresh_token"}}, &tok); err != nil {
		return "", fmt.Errorf("Google token refresh: %w", err)
	}
	s.gtok = gToken{tok.Access, time.Now().Add(time.Duration(tok.Expires) * time.Second)}
	return tok.Access, nil
}

func (s *Server) drive(ctx context.Context, method, u string, body io.Reader, hdr map[string]string) (*http.Response, error) {
	tok, err := s.driveToken(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := gHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 && resp.StatusCode != 308 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		return nil, fmt.Errorf("drive %s: %s %s", method, resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func (s *Server) driveFolder(ctx context.Context) (string, error) {
	if id := s.backupCfg().FolderID; id != "" {
		return id, nil
	}
	h, _ := os.Hostname()
	meta, _ := json.Marshal(map[string]string{"name": "Gripen backups (" + h + ")", "mimeType": "application/vnd.google-apps.folder"})
	resp, err := s.drive(ctx, "POST", "https://www.googleapis.com/drive/v3/files", bytes.NewReader(meta), map[string]string{"Content-Type": "application/json"})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var f struct{ ID string }
	json.NewDecoder(resp.Body).Decode(&f)
	if f.ID == "" {
		return "", errors.New("drive: couldn't create the backup folder")
	}
	return f.ID, s.setBackup(func(b *BackupConfig) { b.FolderID = f.ID })
}

// driveUpload streams src into a new file with a resumable upload, in 8 MiB
// pieces (the size is unknown until the end).
func (s *Server) driveUpload(ctx context.Context, name string, src io.Reader) (string, error) {
	folder, err := s.driveFolder(ctx)
	if err != nil {
		return "", err
	}
	meta, _ := json.Marshal(map[string]any{"name": name, "parents": []string{folder}})
	resp, err := s.drive(ctx, "POST", "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable", bytes.NewReader(meta),
		map[string]string{"Content-Type": "application/json; charset=UTF-8", "X-Upload-Content-Type": "application/octet-stream"})
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "https://www.googleapis.com/") {
		return "", errors.New("drive: unexpected upload location")
	}
	buf := make([]byte, 8<<20)
	var off int64
	for {
		n, rerr := io.ReadFull(src, buf)
		if rerr != nil && rerr != io.EOF && rerr != io.ErrUnexpectedEOF {
			return "", rerr
		}
		final := rerr != nil
		rng := fmt.Sprintf("bytes %d-%d/*", off, off+int64(n)-1)
		if final {
			rng = fmt.Sprintf("bytes %d-%d/%d", off, off+int64(n)-1, off+int64(n))
			if n == 0 {
				rng = fmt.Sprintf("bytes */%d", off)
			}
		}
		resp, err := s.drive(ctx, "PUT", loc, bytes.NewReader(buf[:n]), map[string]string{"Content-Range": rng})
		if err != nil {
			return "", err
		}
		off += int64(n)
		if final {
			defer resp.Body.Close()
			var f struct{ ID string }
			json.NewDecoder(resp.Body).Decode(&f)
			return f.ID, nil
		}
		resp.Body.Close()
	}
}

type driveFile struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Size    string    `json:"size"`
	Created time.Time `json:"createdTime"`
}

func (f driveFile) Site() string {
	i := strings.LastIndex(strings.TrimSuffix(f.Name, ".gpbk"), "-")
	if i < 16 {
		return ""
	}
	return f.Name[:i-9] // NAME-YYYYMMDD-HHMMSS.gpbk
}

func (s *Server) driveList(ctx context.Context) ([]driveFile, error) {
	folder, err := s.driveFolder(ctx)
	if err != nil {
		return nil, err
	}
	q := url.Values{"q": {"'" + folder + "' in parents and trashed=false"}, "orderBy": {"createdTime desc"},
		"fields": {"files(id,name,size,createdTime)"}, "pageSize": {"500"}}
	resp, err := s.drive(ctx, "GET", "https://www.googleapis.com/drive/v3/files?"+q.Encode(), nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct{ Files []driveFile }
	return out.Files, json.NewDecoder(resp.Body).Decode(&out)
}

// --- running backups ---

// backupSite streams root's archive for one site through encryption into dst.
// The root stream reports failures in a trailer, since the status code is
// already sent by then.
func (s *Server) backupSite(ctx context.Context, name string, dst io.Writer, encrypt bool) error {
	resp, err := s.root.Raw(ctx, "backup", "GET", "/sites/"+name+"/backup", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if encrypt {
		key, err := s.backupKey()
		if err != nil {
			return err
		}
		err = encryptStream(key, dst, resp.Body)
	} else {
		_, err = io.Copy(dst, resp.Body)
	}
	if err == nil {
		if e := resp.Trailer.Get("X-Backup-Error"); e != "" {
			err = errors.New(e)
		}
	}
	return err
}

func (s *Server) runBackups(ctx context.Context) error {
	var sites []api.Site
	if err := s.root.Do(ctx, "backup", "GET", "/sites", nil, &sites); err != nil {
		return err
	}
	keep := max(s.backupCfg().Keep, 1)
	var errs []error
	for _, st := range sites {
		if st.Type == api.TypeProxy {
			continue
		}
		name := st.Name + "-" + time.Now().UTC().Format("20060102-150405") + ".gpbk"
		pr, pw := io.Pipe()
		go func() { pw.CloseWithError(s.backupSite(ctx, st.Name, pw, true)) }()
		id, err := s.driveUpload(ctx, name, bufio.NewReaderSize(pr, 256<<10))
		pr.CloseWithError(errors.New("upload ended"))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", st.Name, err))
			if id != "" {
				s.drive(ctx, "DELETE", "https://www.googleapis.com/drive/v3/files/"+id, nil, nil)
			}
			continue
		}
		log.Printf("backups: %s uploaded as %s", st.Name, name)
		// Retention: newest `keep` per site.
		if files, err := s.driveList(ctx); err == nil {
			n := 0
			for _, f := range files {
				if f.Site() == st.Name {
					if n++; n > keep {
						if r, err := s.drive(ctx, "DELETE", "https://www.googleapis.com/drive/v3/files/"+f.ID, nil, nil); err == nil {
							r.Body.Close()
						}
					}
				}
			}
		}
	}
	err := errors.Join(errs...)
	s.setBackup(func(b *BackupConfig) { b.LastRun, b.LastErr = time.Now().UTC(), errStr(err) })
	if err != nil {
		s.alerts.alert("backup", 12*time.Hour, "❌ Backup failed", err.Error())
	}
	return err
}

// backupScheduler runs the daily backup at the configured UTC hour.
func (s *Server) backupScheduler() {
	for range time.Tick(time.Minute) {
		c := s.backupCfg()
		now := time.Now().UTC()
		if c.Refresh == "" || now.Hour() != c.Hour || c.LastRun.Format("2006-01-02") == now.Format("2006-01-02") {
			continue
		}
		if !s.backupBusy.TryLock() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
		s.runBackups(ctx)
		cancel()
		s.backupBusy.Unlock()
	}
}

// --- handlers ---

func (s *Server) backupsPage(w http.ResponseWriter, r *http.Request) {
	c := s.backupCfg()
	d := map[string]any{"Connected": c.Refresh != "", "HasSecret": c.ClientSecret != "", "Error": ""}
	c.ClientSecret, c.Refresh, c.Key = "", "", "" // never sent to the browser
	d["Cfg"] = c
	var sites []api.Site
	s.root.Do(r.Context(), actor(r), "GET", "/sites", nil, &sites)
	d["Sites"] = sites
	if c.Refresh != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		files, err := s.driveList(ctx)
		cancel()
		d["Files"], d["Error"] = files, errStr(err)
	}
	s.render(w, r, "backups", "Backups", d)
}

func (s *Server) saveBackupSettings(w http.ResponseWriter, r *http.Request) {
	id, secret := strings.TrimSpace(r.PostFormValue("client_id")), strings.TrimSpace(r.PostFormValue("client_secret"))
	hour, _ := strconv.Atoi(r.PostFormValue("hour"))
	keep, _ := strconv.Atoi(r.PostFormValue("keep"))
	if id != "" && !reGoogleID.MatchString(id) {
		s.back(w, r, "/backups", "That doesn't look like a Google OAuth client ID (…apps.googleusercontent.com).")
		return
	}
	err := s.setBackup(func(b *BackupConfig) {
		if id != b.ClientID {
			b.Refresh, b.FolderID = "", "" // a new client needs a new sign-in
		}
		b.ClientID = id
		if secret != "" {
			b.ClientSecret = secret
		}
		b.Hour, b.Keep = min(max(hour, 0), 23), min(max(keep, 1), 90)
	})
	msg := "Backup settings saved."
	if err != nil {
		msg = err.Error()
	}
	s.back(w, r, "/backups", msg)
}

func (s *Server) connectDrive(w http.ResponseWriter, r *http.Request) {
	if c := s.backupCfg(); c.ClientID == "" || c.ClientSecret == "" {
		s.frag(w, "op-result", map[string]any{"Err": "save a Google OAuth client ID and secret first"})
		return
	}
	code, u, err := s.startDeviceAuth(r.Context())
	if err != nil {
		s.frag(w, "op-result", map[string]any{"Err": "Google: " + err.Error()})
		return
	}
	s.frag(w, "device-code", map[string]string{"Code": code, "URL": u})
}

func (s *Server) disconnectDrive(w http.ResponseWriter, r *http.Request) {
	s.setBackup(func(b *BackupConfig) { b.Refresh, b.FolderID = "", "" })
	s.back(w, r, "/backups", "Google Drive disconnected. Existing backups stay in your Drive.")
}

func (s *Server) backupNow(w http.ResponseWriter, r *http.Request) {
	if s.backupCfg().Refresh == "" {
		s.frag(w, "op-result", map[string]any{"Err": "connect Google Drive first"})
		return
	}
	if !s.backupBusy.TryLock() {
		s.frag(w, "op-result", map[string]any{"Err": "a backup is already running"})
		return
	}
	go func() {
		defer s.backupBusy.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
		defer cancel()
		s.runBackups(ctx)
	}()
	s.frag(w, "op-result", map[string]any{"OK": true, "Msg": "Backup started. Refresh this page in a minute to see it."})
}

// showKey reveals the encryption key once the admin re-enters their password.
func (s *Server) showBackupKey(w http.ResponseWriter, r *http.Request) {
	if !s.reauth(r, r.PostFormValue("password")) {
		s.frag(w, "op-result", map[string]any{"Err": "wrong password"})
		return
	}
	k, err := s.backupKey()
	if err != nil {
		s.frag(w, "op-result", map[string]any{"Err": err.Error()})
		return
	}
	s.frag(w, "backup-key", base64.StdEncoding.EncodeToString(k))
}

// downloadBackup streams a site's plain .tar.gz to the browser.
func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+"-"+time.Now().UTC().Format("20060102-150405")+`.tar.gz"`)
	if err := s.backupSite(r.Context(), name, w, false); err != nil {
		log.Printf("download backup %s: %v", name, err)
	}
}

// restoreBackup restores from a Drive file or an uploaded .gpbk/.tar.gz.
func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	name, ok := siteName(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<30)
	mr, err := r.MultipartReader()
	if err != nil {
		s.frag(w, "op-result", map[string]any{"Err": "expected a form"})
		return
	}
	form := map[string]string{}
	var src io.Reader
	for {
		p, err := mr.NextPart()
		if err != nil {
			break
		}
		if p.FormName() == "file" && p.FileName() != "" {
			src = p
			break
		}
		v, _ := io.ReadAll(io.LimitReader(p, 4096))
		form[p.FormName()] = string(v)
	}
	if id := form["drive_id"]; src == nil && id != "" {
		if !regexp.MustCompile(`^[A-Za-z0-9_-]{10,100}$`).MatchString(id) {
			s.frag(w, "op-result", map[string]any{"Err": "bad file id"})
			return
		}
		resp, err := s.drive(r.Context(), "GET", "https://www.googleapis.com/drive/v3/files/"+id+"?alt=media", nil, nil)
		if err != nil {
			s.frag(w, "op-result", map[string]any{"Err": err.Error()})
			return
		}
		defer resp.Body.Close()
		src = resp.Body
	}
	if src == nil {
		s.frag(w, "op-result", map[string]any{"Err": "choose a backup file or a Drive backup"})
		return
	}
	br := bufio.NewReaderSize(src, 64<<10)
	head, _ := br.Peek(len(bkMagic))
	var plain io.Reader = br
	if string(head) == bkMagic {
		key, err := s.backupKey()
		if err != nil {
			s.frag(w, "op-result", map[string]any{"Err": err.Error()})
			return
		}
		pr, pw := io.Pipe()
		go func() { pw.CloseWithError(decryptStream(key, pw, br)) }()
		defer pr.Close()
		plain = pr
	}
	q := url.Values{}
	if form["db"] == "on" {
		q.Set("db", "1")
	}
	if form["live"] == "on" {
		q.Set("live", "1")
	}
	_, logText, err := s.runOp(r.Context(), actor(r), "/sites/"+name+"/restore?"+q.Encode(), plain)
	if err == nil {
		w.Header().Set("HX-Trigger", "deployed")
	}
	s.frag(w, "op-result", map[string]any{"OK": err == nil, "Msg": "Backup restored.", "Err": errStr(err), "Log": logText})
}
