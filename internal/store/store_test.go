package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "rock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestUsers(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	n, err := s.UserCount(ctx)
	if err != nil || n != 0 {
		t.Fatalf("count = %d, %v", n, err)
	}
	u, err := s.CreateUser(ctx, "admin", "hash", "recovery")
	if err != nil {
		t.Fatal(err)
	}
	if u.ID == 0 || u.Role != "admin" || u.Username != "admin" {
		t.Fatalf("user = %+v", u)
	}
	if n, _ = s.UserCount(ctx); n != 1 {
		t.Fatalf("count = %d", n)
	}
	got, err := s.UserByName(ctx, "admin")
	if err != nil || got.PasswordHash != "hash" || got.RecoveryHash != "recovery" {
		t.Fatalf("by name = %+v, %v", got, err)
	}
	if err := s.UpdatePassword(ctx, u.ID, "hash2"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.UserByID(ctx, u.ID)
	if got.PasswordHash != "hash2" {
		t.Fatalf("hash = %q", got.PasswordHash)
	}
	if _, err := s.UserByName(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestSessions(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, "admin", "h", "")
	now := time.Now().Unix()
	if err := s.CreateSession(ctx, "s1", u.ID, "th1", "csrf1", "127.0.0.1", "ua", now, now+3600); err != nil {
		t.Fatal(err)
	}
	got, err := s.SessionByHash(ctx, "th1")
	if err != nil || got.Username != "admin" || got.CSRF != "csrf1" || got.Revoked {
		t.Fatalf("session = %+v, %v", got, err)
	}
	if err := s.TouchSession(ctx, "s1", now+10, now+7200); err != nil {
		t.Fatal(err)
	}
	got, _ = s.SessionByHash(ctx, "th1")
	if got.LastSeen != now+10 || got.ExpiresAt != now+7200 {
		t.Fatalf("last seen = %d, expires = %d", got.LastSeen, got.ExpiresAt)
	}
	if err := s.CreateSession(ctx, "s2", u.ID, "th2", "csrf2", "", "", now, now+3600); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListSessions(ctx, u.ID)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %d, %v", len(list), err)
	}
	if err := s.RevokeUserSessions(ctx, u.ID, "s1"); err != nil {
		t.Fatal(err)
	}
	list, _ = s.ListSessions(ctx, u.ID)
	for _, v := range list {
		if v.ID == "s2" && !v.Revoked {
			t.Fatalf("s2 should be revoked")
		}
		if v.ID == "s1" && v.Revoked {
			t.Fatalf("s1 should be kept")
		}
	}
	if err := s.RevokeSession(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.SessionByHash(ctx, "th1")
	if !got.Revoked {
		t.Fatalf("s1 not revoked")
	}
	if err := s.PurgeExpired(ctx, now-1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByHash(ctx, "th1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("purged session err = %v", err)
	}
}

func TestAuditPagination(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		action := "auth.login"
		if i == 4 {
			action = "settings.update"
		}
		if err := s.AppendAudit(ctx, "admin", action, "t", "d", "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.ListAudit(ctx, 3, 0, "")
	if err != nil || len(all) != 3 {
		t.Fatalf("len = %d, %v", len(all), err)
	}
	if all[0].ID <= all[1].ID {
		t.Fatalf("not newest first: %+v", all)
	}
	next, err := s.ListAudit(ctx, 3, all[2].ID, "")
	if err != nil || len(next) != 2 {
		t.Fatalf("next = %d, %v", len(next), err)
	}
	filtered, err := s.ListAudit(ctx, 10, 0, "settings.update")
	if err != nil || len(filtered) != 1 || filtered[0].Action != "settings.update" {
		t.Fatalf("filtered = %+v, %v", filtered, err)
	}
}

func TestSettingsAndTokens(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, "admin", "h", "")
	if _, ok, err := s.Setting(ctx, "missing"); ok || err != nil {
		t.Fatalf("missing = %v, %v", ok, err)
	}
	if err := s.SetSetting(ctx, "auth.max_failures", "5"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(ctx, "auth.max_failures", "7"); err != nil {
		t.Fatal(err)
	}
	v, ok, err := s.Setting(ctx, "auth.max_failures")
	if err != nil || !ok || v != "7" {
		t.Fatalf("setting = %q, %v, %v", v, ok, err)
	}
	all, _ := s.Settings(ctx)
	if all["auth.max_failures"] != "7" {
		t.Fatalf("all = %v", all)
	}
	if err := s.CreateToken(ctx, "t1", u.ID, "ci", "read", "h1", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	tok, uid, err := s.TokenByHash(ctx, "h1")
	if err != nil || uid != u.ID || tok.Scope != "read" {
		t.Fatalf("token = %+v, %d, %v", tok, uid, err)
	}
	if err := s.TouchToken(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListTokens(ctx, u.ID)
	if err != nil || len(list) != 1 || list[0].LastUsedAt == 0 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := s.DeleteToken(ctx, u.ID, "t1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteToken(ctx, u.ID, "t1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestLoginFailures(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if f, err := s.Failures(ctx, "admin", "10.0.0.1"); err != nil || f.Count != 0 {
		t.Fatalf("initial = %+v, %v", f, err)
	}
	f, err := s.RecordFailure(ctx, "admin", "10.0.0.1", 2, time.Minute)
	if err != nil || f.Count != 1 || f.LockedUntil != 0 {
		t.Fatalf("first = %+v, %v", f, err)
	}
	f, err = s.RecordFailure(ctx, "admin", "10.0.0.1", 2, time.Minute)
	if err != nil || f.LockedUntil <= time.Now().Unix() {
		t.Fatalf("second = %+v, %v", f, err)
	}
	if err := s.ClearFailures(ctx, "admin", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	f, _ = s.Failures(ctx, "admin", "10.0.0.1")
	if f.Count != 0 || f.LockedUntil != 0 {
		t.Fatalf("after clear = %+v", f)
	}
}

// TestRecordFailureConcurrent runs the counter from many goroutines. The old
// read-modify-write lost increments; the single upsert must not.
func TestRecordFailureConcurrent(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	const workers = 8
	const perWorker = 10
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				if _, err := s.RecordFailure(ctx, "admin", "10.0.0.9", 0, time.Minute); err != nil {
					t.Errorf("RecordFailure: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	f, err := s.Failures(ctx, "admin", "10.0.0.9")
	if err != nil {
		t.Fatal(err)
	}
	if want := workers * perWorker; f.Count != want {
		t.Fatalf("count = %d, want %d", f.Count, want)
	}
}
