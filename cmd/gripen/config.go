package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// A project's panel and site live in .gripen.json, found by walking up from
// the working directory; it holds no secrets and can be committed. Deploy
// tokens stay out of the project, in the user's config dir, one per panel and
// site.

const projectFile = ".gripen.json"

type project struct {
	URL  string `json:"url"`
	Site string `json:"site"`
	Pin  string `json:"pin,omitempty"`
	Dir  string `json:"dir,omitempty"` // what `gripen deploy` uploads, relative to the file
}

// findProject returns the nearest .gripen.json and its directory, or a zero
// project when there is none.
func findProject() (project, string, error) {
	d, err := os.Getwd()
	if err != nil {
		return project{}, "", err
	}
	for {
		f := filepath.Join(d, projectFile)
		p, err := readProject(f)
		if err == nil {
			return p, d, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return p, "", fmt.Errorf("%s: %w", f, err)
		}
		up := filepath.Dir(d)
		if up == d {
			return project{}, "", nil
		}
		d = up
	}
}

func tokensFile() (string, error) {
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "gripen", "tokens.json"), nil
}

func tokenKey(panel, site string) string { return strings.TrimRight(panel, "/") + "#" + site }

func loadTokens() (map[string]string, error) {
	m := map[string]string{}
	f, err := tokensFile()
	if err != nil {
		return m, err
	}
	b, err := os.ReadFile(f)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("%s: %w", f, err)
	}
	return m, nil
}

func storedToken(panel, site string) string {
	m, _ := loadTokens()
	return m[tokenKey(panel, site)]
}

func saveToken(panel, site, token string) (string, error) {
	m, err := loadTokens()
	if err != nil {
		return "", err
	}
	m[tokenKey(panel, site)] = token
	f, _ := tokensFile()
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return "", err
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	tmp, err := os.CreateTemp(filepath.Dir(f), "tokens-*") // created 0600
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return f, os.Rename(tmp.Name(), f)
}

// link connects the working directory to a site: it asks for whatever the
// flags didn't give, checks the token against the panel, then writes
// .gripen.json here and stores the token.
func link(args []string) error {
	old, _ := readProject(projectFile)
	fs := flag.NewFlagSet("link", flag.ExitOnError)
	panel := fs.String("url", old.URL, "panel URL")
	site := fs.String("site", old.Site, "site name")
	pin := fs.String("pin", old.Pin, "panel certificate SHA-256 (self-signed panels only)")
	dir := fs.String("dir", old.Dir, "folder `gripen deploy` uploads, e.g. dist")
	fs.Parse(args)

	in := bufio.NewReader(os.Stdin)
	ask := func(prompt, def string) string {
		if def != "" {
			return def
		}
		fmt.Print(prompt)
		s, _ := in.ReadString('\n')
		return strings.TrimSpace(s)
	}
	p := project{
		URL:  strings.TrimRight(ask("Panel URL (e.g. https://panel.example.com/admin): ", *panel), "/"),
		Site: ask("Site name: ", *site),
		Pin:  *pin,
		Dir:  *dir,
	}
	if p.URL == "" || p.Site == "" {
		return errors.New("a panel URL and a site name are needed")
	}
	if u, err := url.Parse(p.URL); err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("panel URL %q: use https://host/admin", p.URL)
	}
	token := os.Getenv("GRIPEN_TOKEN")
	if token == "" {
		token = storedToken(p.URL, p.Site)
	}
	token = ask("Deploy token (create one on the site's page): ", token)
	if token == "" {
		return errors.New("a deploy token is needed")
	}

	req, err := http.NewRequest("GET", p.URL+"/api/sites/"+url.PathEscape(p.Site), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := httpClient(p.Pin).Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the panel refused the token for %s: %s", p.Site, resp.Status)
	}

	b, _ := json.MarshalIndent(p, "", "  ")
	if err := os.WriteFile(projectFile, append(b, '\n'), 0o644); err != nil {
		return err
	}
	f, err := saveToken(p.URL, p.Site, token)
	if err != nil {
		return err
	}
	fmt.Printf("Linked this folder to %s on %s.\n%s can be committed; the token is stored in %s.\n", p.Site, p.URL, projectFile, f)
	return nil
}

func readProject(f string) (project, error) {
	var p project
	b, err := os.ReadFile(f)
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}

func firstSet(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
