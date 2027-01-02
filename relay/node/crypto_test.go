package main

import (
	"encoding/base64"
	"testing"
)

// Fixed test identities, in the form IdentityFromBytes reads.
const (
	alicePrivB64 = "SJ/HjsQby4jALOIt0cDTB8oi2E09ogbVbJw9Dngt3U/N5VM7BER+rrCkYOGABvyX9HwPcU1tCT3DD55exlZGLmB6ZZUVXsrx7uyU9ajFu4V76aM1ClgqY8/Q3pPk8mqg"
	alicePubB64  = "TXznjBTyvpX/TO1ubGeTej4ETnOLcQ840nekLGx1ynpNKabN9RJ48gHuLBJCZ28AjEA1ac5Qmnk30M7E8ST4NwwseDiEyJ3MXI8irBBZmXiywZI050QqC5GzqR4T0K0hGYeWJc6bagk/CMDoqwr3QB6alJSoW3IEG1yi6JkaOWm2tXRo6goTSHcVmmG2OWQJ+8BxcwCuqDOcnJVITL1PyIJBcDQ7ijfmIXpwQqHjkbumTFiRsmKSUlYwlmvb4crnt3+wIB9lSFlctToaCK0sCCdd2xtCSoopESBsQ3NqxIskUJKuQyh8V2aEhGudLIKPN4A1g59bKyfDxGXZo5thxiGIdF2vUxIesXA6Bsm8IWvUh7599g1t+i1ha65BaEcBMFhdtZ86B8iR53yehgs+CmF6URC1lZ66ScAmEEcqpbXuErXSpxEmSLwTPJoapn1odnZn01xX07YDZsVBRhUSIUriJxcmQDZcMFh5p2ZuZo6C6XLX8FHRI2QpxCn5A12mxTpPt3dMYaJ9ADsBcinP6oKPGpy9eRw9kmQzOlUlRjCZ1VQrGW+ssLRzcr0lKB2oBHynR6v4Inm5UMsPJT0oMnC3CFReNLsQQYfbRUdXucJ8IIejtRICaDjWgEyS6rYTNW6Vdp4jCckPoK0xt6oxaDVhcHfPqjLTtZY8+sonMkJKWiovcD3MF4YEnDPlzCI1txefdK2za1+iY8Pv0B7TCoQVe1H/E4TjohBo2r0ApBN3ocmkRR6+AISmehpaRpUU12E+WZQehEnrezZxZo2C4EpU2mDNmV340h96SV9zJy0bOFtyeZb6i3fAo6my4oYIyQsLUJJXeCS/kQ/vQF/bZykmy46sQHSGqDG2SQ7CYEYqdmd0MjqY9Dv6912z2a3LRiDdkJFTOLNfjBvRSVx8g0ECcT0VdFfpoMQzESPGd7Fy8CnX6YECBScmKV4Q1KUnA0SPmVk2F83JSi4Cu2pfOxV1BSAd+mJL24xBpkGBKkKfYgDWdQsxvDwVQFp9FAFhKE02LJ8tKMQwA3y/9QmWFm5JRiYxxjUGML88kRkbsy1MCQlVMXKOp1AxoU+XnB0SDD5f9qXPe1sJVD+1fCOlQi5E8VUU4h30Rk7X9qKNd0yFEnsh2KGg+ALK9KL3JI8hXHU+Ay7N6grswl7P4rzcl3FEwasa23cdWS7RESlmYCvfJ4fXBZGmvKaoulw8ZWCzlTjLQw/S8aZCp8F6YAd/2MuSxAwEZQLn4D4I+oRgA2Ssi5XTk32BWy0fKJ+iBIeCYC5++pyBk2ClED/js0KvBcMS9cGkdcnLWC3+CnQYBxWrC64RY6TnBREs2kfvKbAB1a2WmHq5wWThhgDGlXH/ZUpwcIFEknOxar3Qxs7HFLsVWyonJYDpqABFJhhZtrg4I3rywMiF4EZXXJk6abHeIFMPsAnLJ5SQGq5aUHNNGY3v2Vwws5vGo2hgOGjkE7vjwFfzta69SwDyTEBy10RHq3j3JrQL9szWiKHNsWT1KGSDBcoC8YcgiS/wQkq/BD3/xl+p4Ln+WFKU8LCd2BpnAZrMFkbNISPONxrx9WhZqYf+IOCgGOA2Fc1mndGvlKz6j/akhW2ep27wOdSW99IVFA=="
	bobPrivB64   = "MG/FqbTxCLKs7zJnDGSs8NFdkgqm6Olz200G7RP6HmQqQ/2OxM2ehO/yOngKmlzsN55765KxNLGFOJwbT1mFW5OV/6cKs9Mysz3tW1DYnTVI2W6LRtb8bF/6isb3VFH1"
)

// TestIdentityFromBytesVector checks that a stored 96-byte identity yields the expected public key
// (the ML-KEM-768 key comes from its 64-byte seed).
func TestIdentityFromBytesVector(t *testing.T) {
	alicePriv, err := base64.StdEncoding.DecodeString(alicePrivB64)
	if err != nil {
		t.Fatal(err)
	}
	alicePubWant, err := base64.StdEncoding.DecodeString(alicePubB64)
	if err != nil {
		t.Fatal(err)
	}
	bobPriv, err := base64.StdEncoding.DecodeString(bobPrivB64)
	if err != nil {
		t.Fatal(err)
	}

	alice, err := IdentityFromBytes(alicePriv)
	if err != nil {
		t.Fatalf("load alice: %v", err)
	}
	if !bytesEqual(alice.Pub, alicePubWant) {
		t.Fatal("alice's public key does not match the vector — seed loading is wrong")
	}
	if _, err := IdentityFromBytes(bobPriv); err != nil {
		t.Fatalf("load bob: %v", err)
	}
}
