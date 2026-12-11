// Command profile inspects an OVPN profile without connecting.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/hamedsanaei/openvpn-go/profile"
)

func main() {
	path := flag.String("profile", "", "path to the OVPN profile")
	flag.Parse()
	if *path == "" {
		log.Fatal("use -profile to select an OVPN profile")
	}
	root, err := os.OpenRoot(filepath.Dir(*path))
	if err != nil {
		log.Fatal(err)
	}
	defer root.Close()
	file, err := os.Open(*path)
	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()
	cfg, diagnostics, err := profile.Parse(file, profile.Options{Root: root})
	for _, diagnostic := range diagnostics {
		fmt.Println(diagnostic.Error())
	}
	if err != nil {
		log.Fatal(err)
	}
	for index, endpoint := range cfg.Endpoints {
		fmt.Printf("%d: %s %s:%d server-name=%s\n", index, endpoint.Network, endpoint.Host, endpoint.Port, endpoint.ServerName)
	}
}
