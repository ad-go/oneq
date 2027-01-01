package exportcrypto

import "testing"

func TestRoundTrip(t *testing.T) {
	plaintext := []byte(`{"format":"oneq-settings","settings":{"user":"admin","password":"hunter2hunter"}}`)
	env, err := Encrypt("correct horse battery staple", plaintext)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt("correct horse battery staple", env)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(plaintext) {
		t.Fatalf("got %q, want %q", got, plaintext)
	}
}

func TestWrongPassphraseFails(t *testing.T) {
	env, err := Encrypt("correct horse battery staple", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt("wrong passphrase here", env); err == nil {
		t.Fatal("decrypted with the wrong passphrase")
	}
}

func TestPassphraseTooShort(t *testing.T) {
	if _, err := Encrypt("short1", []byte("secret")); err == nil {
		t.Fatal("accepted a passphrase under the minimum length")
	}
}

func TestTamperedCiphertextRejected(t *testing.T) {
	env, err := Encrypt("correct horse battery staple", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte{}, env...)
	// flip a byte inside the blob's base64 value, not the JSON structure around it
	idx := len(tampered) - 10
	if tampered[idx] == 'A' {
		tampered[idx] = 'B'
	} else {
		tampered[idx] = 'A'
	}
	if _, err := Decrypt("correct horse battery staple", tampered); err == nil {
		t.Fatal("decrypted a tampered envelope")
	}
}
