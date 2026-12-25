package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/notify"
)

func newEmailCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "email",
		Short: "Check the e-mail configuration (email.smtp)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "test <address>",
		Short: "Send a test e-mail through the configured mail server",
		Long: "Sends a test e-mail to the address at once, with the settings of email.smtp, and\n" +
			"reports the mail server's answer. Use it after configuring e-mail notifications\n" +
			"; it needs no database.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := loadConfig(flags, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			m := cfg.Email.SMTP
			if m.Host == "" {
				return errors.New("e-mail is not configured: set email.smtp.host")
			}
			mailer, err := notify.NewSMTPMailer(notify.SMTPConfig{
				Host: m.Host, Port: m.Port, TLS: m.TLS, Username: m.Username, Password: m.Password,
				From: m.From, Timeout: m.Timeout,
			})
			if err != nil {
				return err
			}
			svc := notify.NewService(notify.Options{Mailer: mailer})
			if err := svc.SendTest(cmd.Context(), args[0]); err != nil {
				return fmt.Errorf("sending the test e-mail: %w", err)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Sent a test e-mail to %s through %s.\n", args[0], m.Host)
			return err
		},
	})
	return cmd
}
