package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
)

// Optional, non-interactive inputs for `hydroxide auth`, for running it unattended
// (for example in a container). Every one of them is opt-in: when its variable is
// unset, auth behaves exactly as before. Proton authentication and encrypted
// session storage are unchanged.

// configuredPassword returns the login or mailbox password from the environment
// (HYDROXIDE_PASSWORD, HYDROXIDE_MAILBOX_PASSWORD) when it is set. Any other
// prompt, including the bridge password, is never answered from the environment.
func configuredPassword(prompt string) (string, bool) {
	name := ""
	switch prompt {
	case "Password":
		name = "HYDROXIDE_PASSWORD"
	case "Mailbox password":
		name = "HYDROXIDE_MAILBOX_PASSWORD"
	}
	if name == "" {
		return "", false
	}
	value := os.Getenv(name)
	return value, value != ""
}

// configuredBridgePassword returns the bridge key to store the session under from
// HYDROXIDE_BRIDGE_PASSWORD, which must be base64 of 32 random bytes
// (`openssl rand -base64 32`). It returns nil when the variable is unset, in which
// case auth generates a bridge password and prints it, as it always has. A value
// that is set but invalid is an error, and the error never contains the value.
func configuredBridgePassword() (*[32]byte, error) {
	encoded := os.Getenv("HYDROXIDE_BRIDGE_PASSWORD")
	if encoded == "" {
		return nil, nil
	}
	value, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(value) != 32 {
		return nil, errors.New("HYDROXIDE_BRIDGE_PASSWORD must be the base64 encoding of 32 random bytes (openssl rand -base64 32)")
	}
	var key [32]byte
	copy(key[:], value)
	return &key, nil
}

// configuredTOTP returns the 2FA code from HYDROXIDE_TOTP when it is set, and
// otherwise prompts and reads one line from stdin, exactly as before. It fails with
// a clear message, instead of submitting an empty code, when nothing is supplied.
func configuredTOTP() (string, error) {
	if code := os.Getenv("HYDROXIDE_TOTP"); code != "" {
		return code, nil
	}
	scanner := bufio.NewScanner(os.Stdin)
	fmt.Printf("2FA TOTP code: ")
	if !scanner.Scan() {
		return "", errors.New("no 2FA code supplied: set HYDROXIDE_TOTP, or run hydroxide auth in a terminal")
	}
	return scanner.Text(), nil
}
