// Copyright 2012-2026 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	testservice "github.com/synadia-io/orbit.go/ntf-client"
)

func TestAuth(t *testing.T) {
	c := newTester(t)
	authBody := `authorization {
  user:     derek
  password: foo
}`
	inst := c.CreateServer(t, false, singleUserPassOpts(authBody)...)
	t.Cleanup(func() { inst.Destroy(t) })

	url := inst.Servers[0].URL
	hostPort := hostPortFromURL(url)

	_, err := nats.Connect(url)
	if err == nil {
		t.Fatal("Should have received an error while trying to connect")
	}

	// This test may be a bit too strict for the future, but for now makes
	// sure that we correctly process the -ERR content on connect.
	if strings.ToLower(err.Error()) != nats.ErrAuthorization.Error() {
		t.Fatalf("Expected error '%v', got '%v'", nats.ErrAuthorization, err)
	}

	if !errors.Is(err, nats.ErrAuthorization) {
		t.Fatalf("Expected error '%v', got '%v'", nats.ErrAuthorization, err)
	}

	nc, err := nats.Connect(fmt.Sprintf("nats://derek:foo@%s", hostPort))
	if err != nil {
		t.Fatal("Should have connected successfully with a token")
	}
	nc.Close()

	// Use Options
	nc, err = nats.Connect(url, nats.UserInfo("derek", "foo"))
	if err != nil {
		t.Fatalf("Should have connected successfully with a token: %v", err)
	}
	nc.Close()
	// Verify that credentials in URL take precedence.
	nc, err = nats.Connect(fmt.Sprintf("nats://derek:foo@%s", hostPort), nats.UserInfo("foo", "bar"))
	if err != nil {
		t.Fatalf("Should have connected successfully with a token: %v", err)
	}
	nc.Close()
}

func TestAuthFailNoDisconnectErrCB(t *testing.T) {
	c := newTester(t)
	authBody := `authorization {
  user:     derek
  password: foo
}`
	inst := c.CreateServer(t, false, singleUserPassOpts(authBody)...)
	t.Cleanup(func() { inst.Destroy(t) })

	copts := nats.GetDefaultOptions()
	copts.Url = inst.Servers[0].URL
	receivedDisconnectErrCB := int32(0)
	copts.DisconnectedErrCB = func(nc *nats.Conn, _ error) {
		atomic.AddInt32(&receivedDisconnectErrCB, 1)
	}

	_, err := copts.Connect()
	if err == nil {
		t.Fatal("Should have received an error while trying to connect")
	}
	if atomic.LoadInt32(&receivedDisconnectErrCB) > 0 {
		t.Fatal("Should not have received a disconnect callback on auth failure")
	}
}

func TestAuthFailAllowReconnect(t *testing.T) {
	c := newTester(t)

	ts := c.CreateServer(t, false)
	t.Cleanup(func() { ts.Destroy(t) })

	authBody := `authorization {
  user:     ivan
  password: foo
}`
	ts2 := c.CreateServer(t, false, singleUserPassOpts(authBody)...)
	t.Cleanup(func() { ts2.Destroy(t) })

	ts3 := c.CreateServer(t, false)
	t.Cleanup(func() { ts3.Destroy(t) })

	servers := []string{
		ts.Servers[0].URL,
		ts2.Servers[0].URL,
		ts3.Servers[0].URL,
	}

	reconnectch := make(chan bool)
	defer close(reconnectch)

	copts := nats.GetDefaultOptions()
	copts.Servers = servers
	copts.AllowReconnect = true
	copts.NoRandomize = true
	copts.MaxReconnect = 10
	copts.ReconnectWait = 100 * time.Millisecond
	nats.ReconnectJitter(0, 0)(&copts)

	copts.ReconnectedCB = func(_ *nats.Conn) {
		reconnectch <- true
	}

	// Connect
	nc, err := copts.Connect()
	if err != nil {
		t.Fatalf("Should have connected ok: %v", err)
	}
	defer nc.Close()

	// Override default handler for test.
	nc.SetErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, _ error) {})

	// Stop the server
	ts.StopServer(t, ts.Servers[0])

	// The client will try to connect to the second server, and that
	// should fail. It should then try to connect to the third and succeed.

	// Wait for the reconnect CB.
	if e := Wait(reconnectch); e != nil {
		t.Fatal("Reconnect callback should have been triggered")
	}

	if nc.IsClosed() {
		t.Fatal("Should have reconnected")
	}

	if nc.ConnectedUrl() != servers[2] {
		t.Fatalf("Should have reconnected to %s, reconnected to %s instead", servers[2], nc.ConnectedUrl())
	}
}

func TestTokenHandlerReconnect(t *testing.T) {
	c := newTester(t)

	// Server 1 has no authorization at all — neutralize the default
	// accounts/system_account/no_auth_user so any client (including ones
	// sending a token) is allowed in.
	ts := c.CreateServer(t, false, singleUserPassOpts(`# no authorization required`)...)
	t.Cleanup(func() { ts.Destroy(t) })

	secret := "S3Cr3T0k3n!"
	authBody := fmt.Sprintf(`authorization {
  token: %q
}`, secret)
	ts2 := c.CreateServer(t, false, singleUserPassOpts(authBody)...)
	t.Cleanup(func() { ts2.Destroy(t) })

	servers := []string{
		ts.Servers[0].URL,
		ts2.Servers[0].URL,
	}

	reconnectch := make(chan bool)
	defer close(reconnectch)

	copts := nats.GetDefaultOptions()
	copts.Servers = servers
	copts.AllowReconnect = true
	copts.NoRandomize = true
	copts.MaxReconnect = 10
	copts.ReconnectWait = 100 * time.Millisecond
	nats.ReconnectJitter(0, 0)(&copts)

	copts.TokenHandler = func() string {
		return secret
	}

	copts.ReconnectedCB = func(_ *nats.Conn) {
		reconnectch <- true
	}

	// Connect
	nc, err := copts.Connect()
	if err != nil {
		t.Fatalf("Should have connected ok: %v", err)
	}
	defer nc.Close()

	// Stop the server
	ts.StopServer(t, ts.Servers[0])

	// The client will try to connect to the second server and succeed.

	// Wait for the reconnect CB.
	if e := Wait(reconnectch); e != nil {
		t.Fatal("Reconnect callback should have been triggered")
	}

	if nc.IsClosed() {
		t.Fatal("Should have reconnected")
	}

	if nc.ConnectedUrl() != servers[1] {
		t.Fatalf("Should have reconnected to %s, reconnected to %s instead", servers[1], nc.ConnectedUrl())
	}
}

func TestTokenAuth(t *testing.T) {
	c := newTester(t)
	secret := "S3Cr3T0k3n!"
	authBody := fmt.Sprintf(`authorization {
  token: %q
}`, secret)
	inst := c.CreateServer(t, false, singleUserPassOpts(authBody)...)
	t.Cleanup(func() { inst.Destroy(t) })

	url := inst.Servers[0].URL
	hostPort := hostPortFromURL(url)

	_, err := nats.Connect(url)
	if err == nil {
		t.Fatal("Should have received an error while trying to connect")
	}

	tokenURL := fmt.Sprintf("nats://%s@%s", secret, hostPort)
	nc, err := nats.Connect(tokenURL)
	if err != nil {
		t.Fatal("Should have connected successfully")
	}
	nc.Close()

	// Use Options
	nc, err = nats.Connect(url, nats.Token(secret))
	if err != nil {
		t.Fatalf("Should have connected successfully: %v", err)
	}
	nc.Close()
	// Verify that token cannot be set when token handler is provided.
	_, err = nats.Connect(url, nats.TokenHandler(func() string { return secret }), nats.Token(secret))
	if err == nil {
		t.Fatal("Should have received an error while trying to connect")
	}
	// Verify that token handler cannot be provided when token is set.
	_, err = nats.Connect(url, nats.Token(secret), nats.TokenHandler(func() string { return secret }))
	if err == nil {
		t.Fatal("Should have received an error while trying to connect")
	}
	// Verify that token in the URL takes precedence.
	nc, err = nats.Connect(tokenURL, nats.Token("badtoken"))
	if err != nil {
		t.Fatalf("Should have connected successfully: %v", err)
	}
	nc.Close()
}

func TestTokenHandlerAuth(t *testing.T) {
	c := newTester(t)
	secret := "S3Cr3T0k3n!"
	authBody := fmt.Sprintf(`authorization {
  token: %q
}`, secret)
	inst := c.CreateServer(t, false, singleUserPassOpts(authBody)...)
	t.Cleanup(func() { inst.Destroy(t) })

	url := inst.Servers[0].URL
	hostPort := hostPortFromURL(url)

	_, err := nats.Connect(url)
	if err == nil {
		t.Fatal("Should have received an error while trying to connect")
	}

	tokenURL := fmt.Sprintf("nats://%s@%s", secret, hostPort)
	nc, err := nats.Connect(tokenURL)
	if err != nil {
		t.Fatal("Should have connected successfully")
	}
	nc.Close()

	// Use Options
	nc, err = nats.Connect(url, nats.TokenHandler(func() string { return secret }))
	if err != nil {
		t.Fatalf("Should have connected successfully: %v", err)
	}
	nc.Close()
	// Verify that token cannot be set when token handler is provided.
	_, err = nats.Connect(url, nats.TokenHandler(func() string { return secret }), nats.Token(secret))
	if err == nil {
		t.Fatal("Should have received an error while trying to connect")
	}
	// Verify that token handler cannot be provided when token is set.
	_, err = nats.Connect(url, nats.Token(secret), nats.TokenHandler(func() string { return secret }))
	if err == nil {
		t.Fatal("Should have received an error while trying to connect")
	}
	// Verify that token handler cannot be provided when token is in URL.
	_, err = nats.Connect(tokenURL, nats.TokenHandler(func() string { return secret }))
	if err == nil {
		t.Fatal("Should have received an error while trying to connect")
	}
}

func TestPermViolation(t *testing.T) {
	c := newTester(t)
	authBody := `authorization {
  users: [
    {
      user: "ivan"
      password: "pwd"
      permissions: {
        publish:   { allow: ["Foo"] }
        subscribe: { allow: ["Bar"] }
      }
    }
  ]
}`
	inst := c.CreateServer(t, false, singleUserPassOpts(authBody)...)
	t.Cleanup(func() { inst.Destroy(t) })

	hostPort := hostPortFromURL(inst.Servers[0].URL)

	errCh := make(chan error, 2)
	errCB := func(_ *nats.Conn, _ *nats.Subscription, err error) {
		errCh <- err
	}
	nc, err := nats.Connect(
		fmt.Sprintf("nats://ivan:pwd@%s", hostPort),
		nats.ErrorHandler(errCB))
	if err != nil {
		t.Fatalf("Error on connect: %v", err)
	}
	defer nc.Close()

	// Cause a publish error
	nc.Publish("Bar", []byte("fail"))
	// Cause a subscribe error
	nc.Subscribe("Foo", func(_ *nats.Msg) {})

	expectedErrorTypes := []string{"publish", "subscription"}
	for _, expectedErr := range expectedErrorTypes {
		select {
		case e := <-errCh:
			if !strings.Contains(strings.ToLower(e.Error()), nats.PERMISSIONS_ERR) {
				t.Fatalf("Did not receive error about permissions")
			}
			if !strings.Contains(strings.ToLower(e.Error()), expectedErr) {
				t.Fatalf("Did not receive error about %q, got %v", expectedErr, e.Error())
			}
			// Make sure subject is not converted to lower case
			if expectedErr == "publish" && !strings.Contains(e.Error(), "Bar") {
				t.Fatalf("Subject Bar not found in error: %v", e)
			} else if expectedErr == "subscribe" && !strings.Contains(e.Error(), "Foo") {
				t.Fatalf("Subject Foo not found in error: %v", e)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Did not get the permission error")
		}
	}
	// Make sure connection has not been closed
	if nc.IsClosed() {
		t.Fatal("Connection should be not be closed")
	}
}

func TestConnectMissingCreds(t *testing.T) {
	withServerInstance(t, func(t *testing.T, _ *nats.Conn, inst *testservice.Instance) {
		// Using TEST-NET sample address from RFC 5737.
		testnetaddr := "nats://192.0.2.2:4222"
		_, err := nats.Connect(fmt.Sprintf("%s,%s", inst.Servers[0].URL, testnetaddr), nats.UserCredentials("missing"), nats.DontRandomize())
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("Expected not exists error, got: %v", err)
		}
	})
}

func TestUserInfoHandler(t *testing.T) {
	c := newTester(t)
	initialAccounts := `accounts: {
  A {
    users: [{ user: "pp", password: "foo" }]
  }
}`
	inst := c.CreateServer(t, false,
		testservice.WithAccounts(initialAccounts),
		testservice.WithAuthorization("# no_auth_user intentionally unset"),
		testservice.WithSystemAccount(noSystemAccountBody()),
	)
	t.Cleanup(func() { inst.Destroy(t) })

	user, pass := "pp", "foo"
	userInfoCB := func() (string, string) {
		return user, pass
	}

	// cannot set the user info twice
	_, err := nats.Connect(inst.Servers[0].URL, nats.UserInfo("pp", "foo"), nats.UserInfoHandler(userInfoCB))
	if !errors.Is(err, nats.ErrUserInfoAlreadySet) {
		t.Fatalf("Expected ErrUserInfoAlreadySet, got: %v", err)
	}

	// user/pass from url takes precedence
	badURL := fmt.Sprintf("nats://bad:bad@%s:%d", testerHost(t), inst.Servers[0].Port)
	_, err = nats.Connect(badURL, nats.UserInfoHandler(userInfoCB))
	if !errors.Is(err, nats.ErrAuthorization) {
		t.Fatalf("Expected ErrAuthorization, got: %v", err)
	}

	nc, err := nats.Connect(inst.Servers[0].URL,
		nats.ReconnectWait(100*time.Millisecond),
		nats.UserInfoHandler(userInfoCB))
	if err != nil {
		t.Fatalf("Error on connect: %v", err)
	}
	defer nc.Close()

	// swap the user via UpdateServer + ReloadServer (SIGHUP)
	newAccounts := `accounts: {
  A {
    users: [{ user: "dd", password: "bar" }]
  }
}`
	inst.UpdateServer(t, inst.Servers[0],
		testservice.WithAccounts(newAccounts),
		testservice.WithAuthorization("# no_auth_user intentionally unset"),
		testservice.WithSystemAccount(noSystemAccountBody()),
	)

	user, pass = "dd", "bar"
	status := nc.StatusChanged(nats.CONNECTED)
	inst.ReloadServer(t, inst.Servers[0])
	WaitOnChannel(t, status, nats.CONNECTED)
}

func TestJWTRefreshClientSDK(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	operator, err := nkeys.CreateOperator()
	check(err)
	operatorID, err := operator.PublicKey()
	check(err)
	account, err := nkeys.CreateAccount()
	check(err)
	accountID, err := account.PublicKey()
	check(err)
	accountJWT, err := jwt.NewAccountClaims(accountID).Encode(operator)
	check(err)
	resolver := &server.MemAccResolver{}
	check(resolver.Store(accountID, accountJWT))
	s, err := server.NewServer(&server.Options{
		Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true,
		TrustedKeys: []string{operatorID}, AccountResolver: resolver,
	})
	check(err)
	go s.Start()
	t.Cleanup(s.Shutdown)
	if !s.ReadyForConnections(5 * time.Second) {
		t.Fatal("server did not start")
	}

	key, err := nkeys.CreateUser()
	check(err)
	user, err := key.PublicKey()
	check(err)
	var credentials atomic.Value
	grant := func(maxPayload int64, subjects ...string) {
		t.Helper()
		claims := jwt.NewUserClaims(user)
		claims.Sub.Allow.Add(subjects...)
		claims.Limits.Payload = maxPayload
		token, err := claims.Encode(account)
		check(err)
		credentials.Store(token)
	}
	grant(256, "room.a", "room.b")
	providerErr := errors.New("credential provider unavailable")
	var unavailable atomic.Bool
	provider := func() (string, error) {
		if unavailable.Load() {
			return "", providerErr
		}
		return credentials.Load().(string), nil
	}
	errs := make(chan error, 8)
	nc, err := nats.Connect(s.ClientURL(), nats.UserJWT(provider, key.Sign), nats.NoReconnect(),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { errs <- err }))
	check(err)
	t.Cleanup(nc.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cid, err := nc.GetClientID()
	check(err)
	inspect := func(subject string) server.SubDetail {
		t.Helper()
		conns, err := s.Connz(&server.ConnzOptions{CID: cid, SubscriptionsDetail: true})
		check(err)
		for _, c := range conns.Conns {
			for _, sub := range c.SubsDetail {
				if sub.Subject == subject {
					return sub
				}
			}
		}
		t.Fatalf("missing subscription to %s on original connection", subject)
		return server.SubDetail{}
	}
	deliver := func(sub *nats.Subscription, payload string) {
		t.Helper()
		check(nc.Publish(sub.Subject, []byte(payload)))
		msg, err := sub.NextMsgWithContext(ctx)
		check(err)
		if msg.Sub != sub || string(msg.Data) != payload {
			t.Fatal("unexpected subscription or payload")
		}
	}
	a, err := nc.SubscribeSync("room.a")
	check(err)
	b, err := nc.SubscribeSync("room.b")
	check(err)
	check(nc.FlushWithContext(ctx))
	deliver(a, "before")
	deliver(b, "before")
	unavailable.Store(true)
	if err := nc.RefreshCredentials(ctx); !errors.Is(err, providerErr) {
		t.Fatal("expected the local credential error")
	}
	unavailable.Store(false)
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if err := nc.RefreshCredentials(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("expected cancellation before write")
	}
	deliver(a, "still authorized")
	before := inspect("room.b")
	grant(128, "room.b", "room.c")
	check(nc.RefreshCredentials(ctx))
	select {
	case err := <-errs:
		if !errors.Is(err, nats.ErrPermissionViolation) || !strings.Contains(err.Error(), "room.a") {
			t.Fatal("expected a permission error for room.a")
		}
	case <-ctx.Done():
		t.Fatal("missing subscription removal notification")
	}
	if a.IsValid() || !b.IsValid() || nc.NumSubscriptions() != 1 || nc.MaxPayload() != 128 {
		t.Fatal("refresh did not preserve the allowed subscription and update the payload limit")
	}
	deliver(b, "retained")
	after := inspect("room.b")
	if before.Sid == "" || before.Sid != after.Sid || after.Msgs != before.Msgs+1 {
		t.Fatal("server subscription was replayed")
	}
	check(nc.Publish("room.c", []byte("before subscription")))
	check(nc.FlushWithContext(ctx))
	c, err := nc.SubscribeSync("room.c")
	check(err)
	deliver(c, "added")
	grant(64, "room.b", "room.c")
	check(nc.RefreshCredentials(ctx))
	deliver(b, "second refresh")
	id, err := nc.GetClientID()
	check(err)
	if id != cid || nc.Stats().Reconnects != 0 || nc.MaxPayload() != 64 || nc.NumSubscriptions() != 2 {
		t.Fatal("second refresh changed connection state or missed the new limit")
	}
}
