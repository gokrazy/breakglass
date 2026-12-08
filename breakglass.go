// breakglass is a SSH/SCP server which unpacks received tar archives
// and allows to run commands in the unpacked archive.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/gokrazy/gokapi"
	"github.com/gokrazy/gokapi/ondeviceapi"
	"github.com/gokrazy/gokrazy"

	"golang.org/x/crypto/ssh"
)

var (
	authorizedKeysPath = flag.String("authorized_keys",
		"/perm/breakglass.authorized_keys",
		"path to an OpenSSH authorized_keys file; if the value is 'ec2', fetch the SSH key(s) from the AWS IMDSv2 metadata")

	hostKeyPath = flag.String("host_key",
		"/perm/breakglass.host_key",
		"path to a PEM-encoded MLDSA44-ED25519, ED25519, or RSA private key (will be created with -host_key_algo if missing)")

	hostKeyAlgo = flag.String("host_key_algo",
		"mldsa44-ed25519",
		"host key algorithm to use. One of mldsa44-ed25519, ed25519 or rsa.")

	port = flag.String("port",
		"22",
		"port for breakglass to listen on")

	enableBanner = flag.Bool("enable_banner",
		true,
		"Adds a banner to greet the user on login")

	forwarding = flag.String("forward",
		"",
		"allow port forwarding. Use `loopback` for loopback interfaces and `private-network` for private networks")

	insecureStartOnBoot = flag.Bool("insecure-start-on-boot",
		false,
		"start breakglass on boot (this is considered insecure: breakglass opens an SSH server, this makes your instance accessible from the start)")
)

func loadAuthorizedKeys(path string) (map[string]bool, error) {
	var b []byte
	var err error
	switch path {
	case "ec2":
		b, err = loadAWSEC2SSHKeys()
	default:
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}

	result := make(map[string]bool)

	s := bufio.NewScanner(bytes.NewReader(b))
	for lineNum := 1; s.Scan(); lineNum++ {
		if tr := strings.TrimSpace(s.Text()); tr == "" || strings.HasPrefix(tr, "#") {
			continue
		}
		pubKey, comment, _, _, err := ssh.ParseAuthorizedKey(s.Bytes())
		if err != nil {
			return nil, err
		}
		log.Printf("loaded authorized key: %s, fingerprint %s, comment %q", pubKey.Type(), ssh.FingerprintSHA256(pubKey), comment)
		result[string(pubKey.Marshal())] = true
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	log.Printf("loaded public keys from %s (total: %d)", path, len(result))

	return result, nil
}

func loadHostKey(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	return ssh.ParsePrivateKey(b)
}

func createHostKey(path string) (ssh.Signer, error) {
	var (
		key crypto.PrivateKey
		err error
	)
	switch *hostKeyAlgo {
	case "mldsa44-ed25519":
		key, err = ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	case "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "rsa":
		key, err = rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, fmt.Errorf("unsupported host key algorithm %q", *hostKeyAlgo)
	}
	if err != nil {
		return nil, err
	}

	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0400); err != nil {
		log.Printf("could not save generated host key: %v", err)
		// Intentionally continuing so that breakglass works without writeable storage.
	}

	return ssh.NewSignerFromKey(key)
}

func buildTimestamp() (string, error) {
	cfg, err := gokapi.ConnectOnDevice()
	if err != nil {
		return "", err
	}
	cl := ondeviceapi.NewAPIClient(cfg)
	res, _, err := cl.SuperviseApi.Index(context.Background())
	if err != nil {
		return "", err
	}
	return res.BuildTimestamp, nil
}

var motd string

func initMOTD() error {
	if !*enableBanner {
		return nil
	}

	hostname, err := os.Hostname()
	if err != nil {
		log.Printf("os.Hostname(): %v", err)
		hostname = "gokrazy"
	}
	const maxSpace = "                 "
	if len(hostname) > len(maxSpace) {
		hostname = hostname[:len(maxSpace)]
	}
	hostname += `"`
	if padding := len(maxSpace) - len(hostname); padding > 0 {
		hostname += strings.Repeat(" ", padding)
	}

	buildTimestamp, err := buildTimestamp()
	if err != nil {
		return err
	}

	motd = fmt.Sprintf(`              __                           
 .-----.-----|  |--.----.---.-.-----.--.--.
 |  _  |  _  |    <|   _|  _  |-- __|  |  |
 |___  |_____|__|__|__| |___._|_____|___  |
 |_____|  host:  "%s |_____|
          model: %s
          build: %s
`,
		hostname,
		gokrazy.Model(),
		buildTimestamp)
	return nil
}

func main() {
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	if !*insecureStartOnBoot {
		gokrazy.DontStartOnBoot()
	} else {
		gokrazy.WaitForClock()
	}

	authorizedKeys, err := loadAuthorizedKeys(*authorizedKeysPath)
	if err != nil {
		if os.IsNotExist(err) {
			log.Printf("see https://github.com/gokrazy/breakglass#installation")
		}
		log.Fatal(err)
	}

	if err := initMOTD(); err != nil {
		log.Print(err)
	}

	config := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			if authorizedKeys[string(pubKey.Marshal())] {
				return nil, nil
			}
			return nil, fmt.Errorf("public key not found in %s (%s, fingerprint %s)", *authorizedKeysPath, pubKey.Type(), ssh.FingerprintSHA256(pubKey))
		},
		VerifiedPublicKeyCallback: func(conn ssh.ConnMetadata, pubKey ssh.PublicKey, perms *ssh.Permissions, sigAlgo string) (*ssh.Permissions, error) {
			algos := conn.(ssh.AlgorithmsConnMetadata).Algorithms()
			cipher := algos.Read.Cipher
			if algos.Write.Cipher != algos.Read.Cipher {
				cipher += "/" + algos.Write.Cipher
			}
			algosLine := fmt.Sprintf("kex %s, hostkey %s, cipher %s", algos.KeyExchange, algos.HostKey, cipher)
			if algos.Read.MAC != "" {
				algosLine += ", mac " + algos.Read.MAC
			}

			log.Printf("user %q successfully authorized from %s (%s) with key %s (fingerprint %s), %s", conn.User(), conn.RemoteAddr(), conn.ClientVersion(), sigAlgo, ssh.FingerprintSHA256(pubKey), algosLine)
			return perms, nil
		},
	}

	signer, err := loadHostKey(*hostKeyPath)
	if err != nil {
		// create host key
		if os.IsNotExist(err) {
			log.Println("host key not found, creating initial host key")
			signer, err = createHostKey(*hostKeyPath)
			if err != nil {
				err = fmt.Errorf("could not create host key: %w", err)
			}
		}

		if err != nil {
			log.Fatal(err)
		}
	}
	config.AddHostKey(signer)

	unpackDir, err := os.MkdirTemp("", "breakglass")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(unpackDir)

	// This tmpfs mount ensures that our temp directory is mounted
	// without NOEXEC and that we have plenty of space for payload.
	// It will be cleaned up on process exit because each gokrazy
	// process uses a non-shared mount namespace.
	if err := syscall.Mount("tmpfs", unpackDir, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_RELATIME, "size=500M"); err != nil {
		log.Fatalf("tmpfs on %s: %v", unpackDir, err)
	}

	if err := os.Chdir(unpackDir); err != nil {
		log.Fatal(err)
	}

	if err := os.Setenv("PATH", unpackDir+":"+os.Getenv("PATH")); err != nil {
		log.Fatal(err)
	}

	accept := func(listener net.Listener) {
		for {
			conn, err := listener.Accept()
			if err != nil {
				log.Printf("accept: %v", err)
				continue
			}

			go func(conn net.Conn) {
				_, chans, reqs, err := ssh.NewServerConn(conn, config)
				if err != nil {
					log.Printf("handshake(%s): %v", conn.RemoteAddr(), err)
					return
				}

				// discard all out of band requests
				go ssh.DiscardRequests(reqs)

				for newChannel := range chans {
					handleChannel(newChannel)
				}
			}(conn)
		}
	}

	addrs, err := gokrazy.PrivateInterfaceAddrs()
	if err != nil {
		log.Fatal(err)
	}

	for _, addr := range addrs {
		hostport := net.JoinHostPort(addr, *port)
		listener, err := net.Listen("tcp", hostport)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("listening on %s\n", hostport)
		go accept(listener)
	}

	fmt.Printf("host key: %s, fingerprint: %s\n", signer.PublicKey().Type(), ssh.FingerprintSHA256(signer.PublicKey()))

	select {}
}
