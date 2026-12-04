//go:build !linux

package main

import "fmt"

func server(cmd string, _ []string) error {
	return fmt.Errorf("%q needs Linux; on this machine use deploy, rollback, releases or logs (see gripen help)", cmd)
}
