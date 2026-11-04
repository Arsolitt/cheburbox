package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Arsolitt/cheburbox/generate"
)

// A cross-server hysteria2 outbound must carry the same obfs password and
// user password as the server inbound it targets — on first generation, on
// regeneration, and across the mid-run dirty regeneration an AmneziaWG client
// triggers on the same server (results are written only after the whole DAG
// finishes, so the regeneration rereads the pre-run config.json).
func TestCrossServerHysteria2CredentialsMatch(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	setupServer(t, root, "srv", `{
		"version": 1,
		"endpoint": "1.2.3.4",
		"dns": {"servers": [{"type": "local", "tag": "dns-local"}], "final": "dns-local"},
		"inbounds": [{
			"tag": "hy2-in", "type": "hysteria2", "listen_port": 443,
			"obfs": {"type": "salamander"},
			"tls": {"server_name": "mask.example"},
			"users": [{"name": "client"}]
		}, {
			"tag": "awg-in", "type": "amneziawg", "listen_port": 51820,
			"address": ["10.7.0.1/24"],
			"amnezia": {"protocol": "quic", "preset": "stealth-paranoid"}
		}],
		"outbounds": [{"type": "direct", "tag": "direct"}]
	}`)
	setupServer(t, root, "awg-client", `{
		"version": 1,
		"endpoint": "127.0.0.2",
		"dns": {"servers": [{"type": "local", "tag": "dns-local"}], "final": "dns-local"},
		"outbounds": [{
			"type": "amneziawg", "tag": "awg", "server": "srv", "inbound": "awg-in",
			"address": ["10.7.0.2/32"]
		}]
	}`)
	setupServer(t, root, "client", `{
		"version": 1,
		"endpoint": "127.0.0.1",
		"dns": {"servers": [{"type": "local", "tag": "dns-local"}], "final": "dns-local"},
		"outbounds": [{
			"type": "hysteria2", "tag": "hy", "server": "srv", "inbound": "hy2-in"
		}]
	}`)

	for _, pass := range []string{"first", "regenerated"} {
		var buf bytes.Buffer
		if err := runGenerate(&buf, root, "lib", "", generate.GenerateConfig{}, false); err != nil {
			t.Fatalf("%s pass: runGenerate: %v", pass, err)
		}

		var srv struct {
			Inbounds []struct {
				Tag  string `json:"tag"`
				Obfs *struct {
					Password string `json:"password"`
				} `json:"obfs"`
				Users []struct {
					Name     string `json:"name"`
					Password string `json:"password"`
				} `json:"users"`
			} `json:"inbounds"`
		}
		srvBytes, err := os.ReadFile(filepath.Join(root, "srv", "config.json"))
		if err != nil {
			t.Fatalf("%s pass: read srv config: %v", pass, err)
		}
		if err := json.Unmarshal(srvBytes, &srv); err != nil {
			t.Fatalf("%s pass: parse srv config: %v", pass, err)
		}

		var cli struct {
			Outbounds []struct {
				Tag  string `json:"tag"`
				Obfs *struct {
					Password string `json:"password"`
				} `json:"obfs"`
				Password string `json:"password"`
			} `json:"outbounds"`
		}
		cliBytes, err := os.ReadFile(filepath.Join(root, "client", "config.json"))
		if err != nil {
			t.Fatalf("%s pass: read client config: %v", pass, err)
		}
		if err := json.Unmarshal(cliBytes, &cli); err != nil {
			t.Fatalf("%s pass: parse client config: %v", pass, err)
		}

		var srvObfs, srvUser string
		for _, in := range srv.Inbounds {
			if in.Tag != "hy2-in" {
				continue
			}
			if in.Obfs != nil {
				srvObfs = in.Obfs.Password
			}
			for _, u := range in.Users {
				if u.Name == "client" {
					srvUser = u.Password
				}
			}
		}
		if srvObfs == "" || srvUser == "" {
			t.Fatalf("%s pass: server inbound credentials missing (obfs=%q user=%q)", pass, srvObfs, srvUser)
		}

		for _, out := range cli.Outbounds {
			if out.Tag != "hy" {
				continue
			}
			gotObfs := "<nil>"
			if out.Obfs != nil {
				gotObfs = out.Obfs.Password
			}
			if gotObfs != srvObfs {
				t.Errorf("%s pass: client obfs password %q != server %q", pass, gotObfs, srvObfs)
			}
			if out.Password != srvUser {
				t.Errorf("%s pass: client user password %q != server %q", pass, out.Password, srvUser)
			}
		}
	}
}
