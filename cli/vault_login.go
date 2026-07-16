package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/zoltanf/lpx-cli/internal/lastpass"
	"golang.org/x/term"

	"github.com/zoltanf/lpx-cli/internal/auth"
)

// vaultLoginFlags holds the flag values of `lpx vault login`.
var vaultLoginFlags struct {
	OTP   string
	Trust bool
}

var vaultLoginCmd = &cobra.Command{
	Use:   "login [username]",
	Short: "Log into a LastPass vault (interactive prompts for password + TOTP)",
	Long:  "Prompts for the master password (and a one-time password when the account requires MFA), derives the encryption key, and persists the session to the lpx config directory. The password is never accepted via flag; pipe it on stdin for scripting.",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultLogin(cmd, args)
	},
}

func init() {
	vaultLoginCmd.Flags().StringVar(&vaultLoginFlags.OTP, "otp", "", "one-time password (TOTP) for accounts with MFA")
	vaultLoginCmd.Flags().BoolVar(&vaultLoginFlags.Trust, "trust", false, "mark this device as trusted so future logins skip MFA")
	vaultCmd.AddCommand(vaultLoginCmd)
}

// otpRequiredCauses are the lastpass AuthenticationError causes that mean the
// account needs a one-time password as second factor.
var otpRequiredCauses = []string{
	"googleauthrequired",
	"otprequired",
	"microsoftauthrequired",
	"yubikeyrequired",
	"sesameotprequired",
}

// runVaultLogin implements `lpx vault login`. Prompts go to stderr so stdout
// stays clean for scripting.
func runVaultLogin(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	in := bufio.NewReader(cmd.InOrStdin())

	username := ""
	if len(args) == 1 {
		username = args[0]
	} else {
		u, err := readLine(cmd, in, "Username: ")
		if err != nil {
			return fmt.Errorf("read username: %w", err)
		}
		username = u
	}

	password, err := readPassword(cmd, in, "Password: ")
	if err != nil {
		return fmt.Errorf("read password: %w", err)
	}

	stored, _, err := auth.Login(ctx, username, password, vaultLoginFlags.OTP, vaultLoginFlags.Trust)
	if err != nil && isOTPRequired(err) {
		if vaultLoginFlags.OTP != "" || !stdinIsTerminal(cmd) {
			// No retry possible: the OTP flag was already consumed, or there
			// is no terminal to prompt on. Give the scripted caller a way out.
			return fmt.Errorf("an OTP is required — retry with --otp <code>: %w", err)
		}
		otp, perr := readLine(cmd, in, "One-time password: ")
		if perr != nil {
			return fmt.Errorf("read one-time password: %w", perr)
		}
		stored, _, err = auth.Login(ctx, username, password, otp, vaultLoginFlags.Trust)
	}
	if err != nil {
		return err
	}

	fmt.Fprintf(cmd.OutOrStdout(), "Logged in as %s.\n", stored.Username)
	return nil
}

// isOTPRequired reports whether err is a lastpass authentication error whose
// cause means a one-time password is required as second factor.
func isOTPRequired(err error) bool {
	var authErr *lastpass.AuthenticationError
	if !errors.As(err, &authErr) {
		return false
	}
	msg := strings.ToLower(authErr.Error())
	for _, cause := range otpRequiredCauses {
		if strings.Contains(msg, cause) {
			return true
		}
	}
	return false
}

// isTerminal reports whether fd refers to an interactive terminal. It is a
// package-level seam so tests can simulate a TTY (e.g. for the OTP retry
// prompt) without owning a real one.
var isTerminal = func(fd int) bool { return term.IsTerminal(fd) }

// stdinIsTerminal reports whether the command's input stream is an
// interactive terminal. When the input was replaced with a non-file reader
// (tests, in-memory buffers), the process stdin fd is probed instead so the
// isTerminal seam still decides.
func stdinIsTerminal(cmd *cobra.Command) bool {
	fd := int(os.Stdin.Fd())
	if f, ok := cmd.InOrStdin().(*os.File); ok {
		fd = int(f.Fd())
	}
	return isTerminal(fd)
}

// readLine prints prompt to stderr and reads one line from in, trimming the
// trailing newline. EOF with a non-empty line is accepted (piped input
// without a final newline).
func readLine(cmd *cobra.Command, in *bufio.Reader, prompt string) (string, error) {
	fmt.Fprint(cmd.ErrOrStderr(), prompt)
	line, err := in.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// readPassword prints prompt to stderr and reads a secret: without local echo
// when stdin is a terminal, otherwise as a plain line (scripting/tests).
func readPassword(cmd *cobra.Command, in *bufio.Reader, prompt string) (string, error) {
	if f, ok := cmd.InOrStdin().(*os.File); ok && isTerminal(int(f.Fd())) {
		fmt.Fprint(cmd.ErrOrStderr(), prompt)
		// Known limitation: term.ReadPassword reads from the fd directly,
		// bypassing the bufio.Reader. A multi-line paste at the password
		// prompt can therefore leave the password (or parts of it) in the
		// bufio buffer, where a later readLine would pick it up.
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(cmd.ErrOrStderr())
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return readLine(cmd, in, prompt)
}
