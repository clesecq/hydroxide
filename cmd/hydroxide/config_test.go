package main

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestConfiguredBridgePassword(t *testing.T) {
	// Unset: not configured. auth then generates a bridge password, as it always has.
	t.Setenv("HYDROXIDE_BRIDGE_PASSWORD", "")
	if key, err := configuredBridgePassword(); key != nil || err != nil {
		t.Fatal("an unset variable must leave the stock behaviour untouched")
	}

	// Set but invalid: an error that never repeats the value.
	for _, value := range []string{"password", base64.StdEncoding.EncodeToString([]byte("too short"))} {
		t.Setenv("HYDROXIDE_BRIDGE_PASSWORD", value)
		_, err := configuredBridgePassword()
		if err == nil {
			t.Fatal("accepted invalid key")
		}
		if strings.Contains(err.Error(), value) {
			t.Fatal("error disclosed credential")
		}
	}

	raw := strings.Repeat("x", 32)
	t.Setenv("HYDROXIDE_BRIDGE_PASSWORD", base64.StdEncoding.EncodeToString([]byte(raw)))
	key, err := configuredBridgePassword()
	if err != nil || key == nil || string(key[:]) != raw {
		t.Fatal("configured bridge key was not used")
	}
}

func TestConfiguredPasswords(t *testing.T) {
	t.Setenv("HYDROXIDE_PASSWORD", "login-secret")
	t.Setenv("HYDROXIDE_MAILBOX_PASSWORD", "mailbox-secret")
	for prompt, want := range map[string]string{"Password": "login-secret", "Mailbox password": "mailbox-secret"} {
		got, ok := configuredPassword(prompt)
		if !ok || got != want {
			t.Fatal("wrong configured password")
		}
	}
	if _, ok := configuredPassword("Bridge password"); ok {
		t.Fatal("login password reused as bridge password")
	}

	// Unset: fall through to the interactive prompt.
	t.Setenv("HYDROXIDE_PASSWORD", "")
	t.Setenv("HYDROXIDE_MAILBOX_PASSWORD", "")
	for _, prompt := range []string{"Password", "Mailbox password"} {
		if _, ok := configuredPassword(prompt); ok {
			t.Fatal("an unset variable must fall back to prompting")
		}
	}
}

// withStdin replaces os.Stdin with a pipe holding input (closed afterwards, so
// reading past it hits end of input) for the duration of the test.
func withStdin(t *testing.T, input string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(input); err != nil {
		t.Fatal(err)
	}
	w.Close()
	previous := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = previous; r.Close() })
}

func TestConfiguredTOTP(t *testing.T) {
	// From the environment: stdin is never touched.
	t.Setenv("HYDROXIDE_TOTP", "123456")
	withStdin(t, "999999\n")
	if code, err := configuredTOTP(); err != nil || code != "123456" {
		t.Fatal("configured TOTP not used")
	}

	// Unset: read one line from stdin, as before (including piped input).
	t.Setenv("HYDROXIDE_TOTP", "")
	withStdin(t, "654321\n")
	if code, err := configuredTOTP(); err != nil || code != "654321" {
		t.Fatalf("stdin TOTP not read: %q, %v", code, err)
	}

	// Unset and nothing to read: a clear error, not an empty code sent to Proton.
	withStdin(t, "")
	code, err := configuredTOTP()
	if err == nil || code != "" || !strings.Contains(err.Error(), "HYDROXIDE_TOTP") {
		t.Fatal("missing TOTP must fail with instructions")
	}
}
