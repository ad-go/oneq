// A TOTP code opens one login: the last accepted time step of each account is kept (and replicated),
// and that step or an older one is refused.
package main

const totpUsedMessage = "this code was already used; wait for the next one"

// useTOTPStep records step as used. False: this step, or a later one, was used before.
func (s *Store) useTOTPStep(comm, user string, step int64) (bool, error) {
	res, err := s.db.Exec(`INSERT INTO totp_used (comm, user, step) VALUES (?, ?, ?)
		ON CONFLICT (comm, user) DO UPDATE SET step = excluded.step WHERE excluded.step > totp_used.step`, comm, user, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// useTOTPStep is the same for the configured relay administrator (no community).
func (cfg *adminConfig) useTOTPStep(step int64) (bool, error) {
	if cfg.store != nil {
		return cfg.store.useTOTPStep("", cfg.user, step)
	}
	cfg.totpMu.Lock()
	defer cfg.totpMu.Unlock()
	if step <= cfg.totpLast {
		return false, nil
	}
	cfg.totpLast = step
	return true, nil
}
