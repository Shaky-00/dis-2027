package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"os"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("usage: dis-cli keygen | data-id | sign | issue-subject-proof")
	}
	switch os.Args[1] {
	case "data-id":
		id, err := domain.NewDataID()
		if err != nil {
			return err
		}
		fmt.Println(id)
		return nil
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
		out := fs.String("out", "identity.key", "New private-key file")
		if e := fs.Parse(os.Args[2:]); e != nil {
			return e
		}
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return e
		}
		f, e := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n")
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return nil
	case "sign":
		fs := flag.NewFlagSet("sign", flag.ContinueOnError)
		keyPath := fs.String("key", "identity.key", "Private-key file")
		input := fs.String("request", "request.json", "Unsigned request JSON")
		if e := fs.Parse(os.Args[2:]); e != nil {
			return e
		}
		key, e := loadKey(*keyPath)
		if e != nil {
			return e
		}
		b, e := os.ReadFile(*input)
		if e != nil {
			return e
		}
		var req domain.Request
		if e = json.Unmarshal(b, &req); e != nil {
			return e
		}
		if e = domain.Sign(&req, key); e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(req)
	case "issue-subject-proof":
		fs := flag.NewFlagSet("issue-subject-proof", flag.ContinueOnError)
		keyPath := fs.String("key", "identity.key", "Trusted source issuer private-key file")
		claimPath := fs.String("claim", "claim.json", "Subject claim JSON")
		if err := fs.Parse(os.Args[2:]); err != nil {
			return err
		}
		key, err := loadKey(*keyPath)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(*claimPath)
		if err != nil {
			return err
		}
		var claim domain.SubjectClaim
		if err := json.Unmarshal(data, &claim); err != nil {
			return err
		}
		proof, err := domain.SignSubjectProof(claim, key)
		if err != nil {
			return err
		}
		fmt.Println(proof)
		return nil
	default:
		return fmt.Errorf("unknown command %q", os.Args[1])
	}
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keyText string
	if _, err := fmt.Sscan(string(data), &keyText); err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(keyText)
	return ed25519.PrivateKey(key), err
}
