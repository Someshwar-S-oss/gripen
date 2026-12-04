package root

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxFiles     = 200_000
	maxExtracted = 4 << 30 // ponytail: fixed 4 GiB cap, make it per-site if anyone needs bigger releases
)

// Extract unpacks a .tar.gz or .zip into dest, which must not exist yet.
// A single top-level directory shared by every entry is stripped, so both
// "tar -C dist ." and "zip of the dist folder" land the same way.
//
// Entries escaping dest, symlinks pointing outside it, hard links and device
// files are rejected; all writes go through os.Root. For uploads this runs
// as the site user (gripen _extract), never as root.
func Extract(f *os.File, dest string) error {
	var magic [2]byte
	if _, err := f.ReadAt(magic[:], 0); err != nil {
		return errors.New("archive is empty or unreadable")
	}
	isZip := magic == [2]byte{'P', 'K'}
	if !isZip && magic != [2]byte{0x1f, 0x8b} {
		return errors.New("unsupported archive: upload a .tar.gz or .zip")
	}
	if err := os.Mkdir(dest, 0o755); err != nil {
		return err
	}
	r, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer r.Close()
	x := &extractor{root: r, left: maxExtracted}
	if isZip {
		err = x.zip(f)
	} else {
		err = x.tarGz(f)
	}
	if err != nil {
		os.RemoveAll(dest)
	}
	return err
}

type entry struct {
	name string
	dir  bool
}

type extractor struct {
	root  *os.Root
	top   string // common top-level dir to strip, with trailing slash
	files int
	left  int64
}

func cleanName(n string) string {
	return strings.TrimSuffix(strings.TrimPrefix(n, "./"), "/")
}

func skipName(n string) bool {
	return n == "" || n == "." || n == "__MACOSX" || strings.HasPrefix(n, "__MACOSX/")
}

// commonTop returns "dir/" when every entry lives under the same single
// top-level directory, else "".
func commonTop(es []entry) string {
	top := ""
	for _, e := range es {
		first, _, nested := strings.Cut(e.name, "/")
		if !nested && !e.dir {
			return ""
		}
		if top == "" {
			top = first
		} else if first != top {
			return ""
		}
	}
	if top == "" {
		return ""
	}
	return top + "/"
}

const (
	kDir = iota
	kFile
	kLink
)

func (x *extractor) put(name string, kind int, mode fs.FileMode, link string, r io.Reader) error {
	if !filepath.IsLocal(name) { // before stripping, so "../x" can't become "x"
		return fmt.Errorf("unsafe path in archive: %q", name)
	}
	if x.top != "" {
		if name+"/" == x.top {
			return nil
		}
		name = strings.TrimPrefix(name, x.top)
	}
	if x.files++; x.files > maxFiles {
		return fmt.Errorf("archive has more than %d entries", maxFiles)
	}
	if kind == kDir {
		return x.root.MkdirAll(name, 0o755)
	}
	if dir := path.Dir(name); dir != "." {
		if err := x.root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if kind == kLink {
		if path.IsAbs(link) || !filepath.IsLocal(path.Join(path.Dir(name), link)) {
			return fmt.Errorf("symlink %q points outside the release", name)
		}
		return x.root.Symlink(link, name)
	}
	perm := fs.FileMode(0o644)
	if mode&0o111 != 0 {
		perm = 0o755
	}
	out, err := x.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(r, x.left+1))
	x.left -= n
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && x.left < 0 {
		err = fmt.Errorf("archive expands to more than %d GiB", maxExtracted>>30)
	}
	return err
}

func (x *extractor) tarGz(f *os.File) error {
	// Pass 1: names only, to find a common top directory.
	var es []entry
	if err := walkTar(f, func(h *tar.Header, _ io.Reader) error {
		if n := cleanName(h.Name); !skipName(n) && h.Typeflag != tar.TypeXGlobalHeader {
			es = append(es, entry{n, h.Typeflag == tar.TypeDir})
		}
		return nil
	}); err != nil {
		return err
	}
	x.top = commonTop(es)
	return walkTar(f, func(h *tar.Header, r io.Reader) error {
		n := cleanName(h.Name)
		if skipName(n) {
			return nil
		}
		switch h.Typeflag {
		case tar.TypeDir:
			return x.put(n, kDir, 0, "", nil)
		case tar.TypeReg:
			return x.put(n, kFile, fs.FileMode(h.Mode), "", r)
		case tar.TypeSymlink:
			return x.put(n, kLink, 0, h.Linkname, nil)
		case tar.TypeXGlobalHeader:
			return nil
		default:
			return fmt.Errorf("unsupported entry %q (hard links and device files are not allowed)", n)
		}
	})
}

func walkTar(f *os.File, fn func(*tar.Header, io.Reader) error) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("bad gzip: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("bad tar: %w", err)
		}
		if err := fn(h, tr); err != nil {
			return err
		}
	}
}

func (x *extractor) zip(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		return fmt.Errorf("bad zip: %w", err)
	}
	var es []entry
	for _, zf := range zr.File {
		if n := cleanName(zf.Name); !skipName(n) {
			es = append(es, entry{n, zf.Mode().IsDir()})
		}
	}
	x.top = commonTop(es)
	for _, zf := range zr.File {
		n := cleanName(zf.Name)
		if skipName(n) {
			continue
		}
		m := zf.Mode()
		if m.IsDir() {
			if err := x.put(n, kDir, 0, "", nil); err != nil {
				return err
			}
			continue
		}
		if !m.IsRegular() && m&fs.ModeSymlink == 0 {
			return fmt.Errorf("unsupported entry %q", n)
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		if m&fs.ModeSymlink != 0 {
			var target []byte
			target, err = io.ReadAll(io.LimitReader(rc, 4096))
			if err == nil {
				err = x.put(n, kLink, 0, string(target), nil)
			}
		} else {
			err = x.put(n, kFile, m.Perm(), "", rc)
		}
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
