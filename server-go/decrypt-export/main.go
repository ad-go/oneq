// decrypt-export reverses the admin page's encrypted node export (exportcrypto.Encrypt), so the
// plain {"format":"oneq-settings",...} file can be imported into a client. The passphrase is read
// from stdin, never a flag, so it never lands in shell history or a process listing.
package main

import (
	"bufio"
	"fmt"
	"os"

	"oneqrelaygo/exportcrypto"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: decrypt-export <encrypted-file.json> <output-file.json>   (passphrase read from stdin)")
		os.Exit(2)
	}
	in, out := os.Args[1], os.Args[2]

	envelope, err := os.ReadFile(in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(1)
	}

	fmt.Fprint(os.Stderr, "export passphrase: ")
	passphrase, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, "read passphrase:", err)
		os.Exit(1)
	}
	for len(passphrase) > 0 && (passphrase[len(passphrase)-1] == '\n' || passphrase[len(passphrase)-1] == '\r') {
		passphrase = passphrase[:len(passphrase)-1]
	}

	plaintext, err := exportcrypto.Decrypt(passphrase, envelope)
	if err != nil {
		fmt.Fprintln(os.Stderr, "decrypt:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(out, plaintext, 0600); err != nil {
		fmt.Fprintln(os.Stderr, "write:", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "wrote", out, "- it has the real account password in plain text, delete it once imported")
}
