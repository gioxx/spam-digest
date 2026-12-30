"""HTTP layer: delete-spam flow, dashboard actions, headers, optional login."""

import base64
import datetime
import http.client
import os
import threading
import time
import unittest
import urllib.parse

from support import EMAIL, FakeMail, WebServer, read_mailbox, reset_data, shared, ss, write_state

# Relative to today: delete links expire, so fixed dates would break the tests.
_NOW = datetime.datetime.now()
RUN_TS = (_NOW - datetime.timedelta(days=1)).strftime("%Y-%m-%d %H:%M")
OLDER_TS = (_NOW - datetime.timedelta(days=2)).strftime("%Y-%m-%d %H:%M")


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.web = WebServer()

    @classmethod
    def tearDownClass(cls):
        cls.web.close()

    def setUp(self):
        reset_data()
        os.environ.pop("DASHBOARD_PASS", None)
        os.environ.pop("DASHBOARD_USER", None)
        self.calls, self.opened, self.ran = [], [], []
        self._orig = (ss._get_mailbox_config, ss._open_imap, ss._run_digest)
        ss._get_mailbox_config = lambda e: {"spam_folder": "Junk"}

        def fake_open(cfg, folder=None):
            self.opened.append(folder)
            return FakeMail(self.calls), None
        ss._open_imap = fake_open
        ss._run_digest = lambda action, email=None, allowed_emails=None: (self.ran.append(action) or True, "out")
        self.secret = shared.load_or_create_secret()
        write_state([{"email_address": EMAIL, "spam_folder": "Spam", "uidvalidity": 42,
                      "last_run": RUN_TS, "spam_run_ts": RUN_TS, "confirmed_spam_uids": ["1", "2"]}])

    def tearDown(self):
        ss._get_mailbox_config, ss._open_imap, ss._run_digest = self._orig
        os.environ.pop("DASHBOARD_PASS", None)
        os.environ.pop("DASHBOARD_USER", None)

    def req(self, *a, **k):
        return self.web.request(*a, **k)

    # --- delete confirmed spam -------------------------------------------
    def test_delete_link_from_older_digest_is_refused(self):
        token = shared.sign_delete_token(self.secret, EMAIL, OLDER_TS)
        ok, msg, _, _ = ss._check_delete_link(EMAIL, OLDER_TS, token)
        self.assertFalse(ok)
        self.assertIn("older digest", msg)

    def test_delete_get_confirms_then_post_deletes(self):
        token = shared.sign_delete_token(self.secret, EMAIL, RUN_TS)
        q = urllib.parse.urlencode({"email": EMAIL, "ts": RUN_TS, "token": token})
        status, _, body = self.req("GET", "/action/delete-spam?" + q)
        self.assertEqual(status, 200)
        self.assertEqual(self.calls, [], "GET must never delete")
        self.assertIn("Delete 2 email(s)", body)
        status, _, body = self.req("POST", "/action/delete-spam",
                                   form={"email": EMAIL, "ts": RUN_TS, "token": token})
        self.assertIn("Deleted 2 confirmed spam", body)
        self.assertEqual(self.calls, [("STORE", b"1,2"), ("EXPUNGE", None)])
        self.assertEqual(self.opened[-1], "Spam", "uses the folder the digest actually read")
        self.assertEqual(read_mailbox()["confirmed_spam_uids"], [])
        self.assertIn("Nothing to do", self.req("GET", "/action/delete-spam?" + q)[2])

    # --- dashboard actions -----------------------------------------------
    def test_dashboard_actions_are_post_only(self):
        self.assertEqual(self.req("GET", "/action/run-now")[0], 405)
        self.assertEqual(self.req("GET", "/action/run-mailbox?email=" + EMAIL)[0], 405)
        self.assertEqual(self.ran, [])

    def test_cross_site_post_rejected(self):
        status = self.req("POST", "/action/run-now", form={}, headers={"Sec-Fetch-Site": "cross-site"})[0]
        self.assertEqual(status, 403)
        status = self.req("POST", "/action/regenerate-link", form={"email": EMAIL, "purpose": "filters"},
                          headers={"Sec-Fetch-Site": "cross-site"})[0]
        self.assertEqual(status, 403)
        self.assertEqual(self.ran, [])

    def test_same_origin_post_runs(self):
        status, headers, _ = self.req("POST", "/action/run-now", form={}, headers={"Sec-Fetch-Site": "same-origin"})
        self.assertEqual(status, 303)
        self.assertIn("run_all_started", headers["Location"])
        self.assertEqual(self.req("POST", "/action/dry-run", form={})[0], 303)
        self.assertEqual(self.ran, ["force_send", "dry_run"])

    def test_security_headers_and_forms(self):
        status, headers, body = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("action='/action/run-now'", body)
        self.assertNotIn("href='/action/run-now'", body)

    def test_version_is_shown_only_in_the_footer(self):
        body = self.req("GET", "/")[2]
        header, footer = body.split("</header>", 1)[0], body.split("<footer>", 1)[1]
        self.assertNotIn(f">v{ss.APP_VERSION}<", header)
        self.assertIn(f">v{ss.APP_VERSION}<", footer)

    def test_unknown_and_lookalike_paths_are_404(self):
        self.assertEqual(self.req("GET", "/nope")[0], 404)
        self.assertEqual(self.req("GET", "/reviewxyz?email=x%40example.com&token=t")[0], 404)
        self.assertEqual(self.req("POST", "/filtersfoo", form={})[0], 404)

    def test_bad_or_oversized_content_length(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.web.port, timeout=10)
        conn.putrequest("POST", "/action/delete-spam")
        conn.putheader("Content-Length", "abc")
        conn.endheaders()
        resp = conn.getresponse()
        resp.read()
        conn.close()
        self.assertEqual(resp.status, 400)
        status = self.req("POST", "/action/delete-spam", form={"x": "y" * 5000})[0]
        self.assertEqual(status, 413)

    # --- active configuration panel / startup summary --------------------
    def test_active_configuration_lists_only_set_vars_and_masks_secrets(self):
        env = {"EMAIL_PROVIDER": "resend", "RESEND_API_KEY": "re_TOPSECRET", "AI_MODEL": "claude-haiku-5-5",
               "MAILBOX_CONFIGS": '[{"imap_server":"i.example.com","email_user":"a@example.com","email_pass":"PWSECRET"}]'}
        old = {k: os.environ.get(k) for k in list(env) + ["SMTP_HOST"]}
        os.environ.update(env)
        os.environ.pop("SMTP_HOST", None)
        try:
            html = self.req("GET", "/")[2]
            summary = "\n".join(ss._startup_summary())
        finally:
            for k, v in old.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v
        self.assertIn("Active configuration", html)
        self.assertIn("<td>EMAIL_PROVIDER</td><td><code>resend</code>", html)
        self.assertIn("<td>AI_MODEL</td><td><code>claude-haiku-5-5</code>", html)
        self.assertIn("<td>MAILBOX_CONFIGS</td><td><code>1 mailbox</code>", html)
        self.assertIn("set (hidden)", html)
        self.assertNotIn("<td>SMTP_HOST</td>", html, "unset variables are not listed")
        for secret in ("re_TOPSECRET", "PWSECRET"):
            self.assertNotIn(secret, html)
            self.assertNotIn(secret, summary)
        self.assertIn("EMAIL_PROVIDER=resend", summary)
        self.assertIn("AI: disabled", summary)  # AI_PROVIDER not set

    # --- optional dashboard login (#42, #48) -----------------------------
    def test_login_disabled_by_default(self):
        self.assertEqual(self.req("GET", "/")[0], 200)

    def test_login_required_when_password_set(self):
        os.environ["DASHBOARD_PASS"] = "s3cret"
        status, headers, _ = self.req("GET", "/")
        self.assertEqual(status, 401)
        self.assertTrue(headers["WWW-Authenticate"].startswith('Basic realm="Spam-Digest"'))
        self.assertEqual(self.req("GET", "/", auth="admin:wrong")[0], 401)
        self.assertEqual(self.req("GET", "/", auth="admin:s3cret")[0], 200)
        self.assertEqual(self.req("POST", "/action/run-now", form={})[0], 401)
        self.assertEqual(self.ran, [])
        self.assertEqual(self.req("POST", "/action/run-now", form={}, auth="admin:s3cret")[0], 303)

    def test_custom_user_and_colon_in_password(self):
        os.environ["DASHBOARD_USER"], os.environ["DASHBOARD_PASS"] = "gio", "a:b"
        self.assertEqual(self.req("GET", "/", auth="gio:a:b")[0], 200)
        self.assertEqual(self.req("GET", "/", auth="admin:a:b")[0], 401)
        self.assertEqual(self.req("GET", "/", headers={"Authorization": "Basic !!!"})[0], 401)

    def test_tokenised_routes_not_behind_login(self):
        os.environ["DASHBOARD_PASS"] = "s3cret"
        self.assertEqual(self.req("GET", "/review?email=x%40example.com&token=bad")[0], 403)

    def test_lockout_hides_correct_password(self):
        os.environ["DASHBOARD_PASS"] = "s3cret"
        for _ in range(ss._AUTH_FAIL_MAX):
            self.assertEqual(self.req("GET", "/", auth="admin:nope")[0], 401)
        self.assertEqual(self.req("GET", "/", auth="admin:nope")[0], 429)
        self.assertEqual(self.req("GET", "/", auth="admin:s3cret")[0], 429)
        self.assertEqual(self.req("POST", "/action/run-now", form={}, auth="admin:s3cret")[0], 429)
        # expires after the window
        for dq in ss._auth_fail_state.values():
            for i in range(len(dq)):
                dq[i] -= ss._AUTH_FAIL_WINDOW_SECS + 1
        self.assertEqual(self.req("GET", "/", auth="admin:s3cret")[0], 200)

    def test_concurrent_burst_checks_at_most_the_limit(self):
        """Lockout check and attempt reservation are atomic (Codex review on #48)."""
        os.environ["DASHBOARD_PASS"] = "s3cret"
        checks, lock, real = [], threading.Lock(), ss._check_basic_auth

        def slow_check(header, creds):
            with lock:
                checks.append(1)
            time.sleep(0.05)            # widen the race window
            return real(header, creds)

        statuses = []

        def hit():
            conn = http.client.HTTPConnection("127.0.0.1", self.web.port, timeout=20)
            conn.request("GET", "/", headers={"Authorization": "Basic " + base64.b64encode(b"admin:nope").decode()})
            resp = conn.getresponse()
            resp.read()
            statuses.append(resp.status)

        ss._check_basic_auth = slow_check
        try:
            threads = [threading.Thread(target=hit) for _ in range(30)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        finally:
            ss._check_basic_auth = real
        self.assertEqual(len(checks), ss._AUTH_FAIL_MAX)
        self.assertEqual(statuses.count(401), ss._AUTH_FAIL_MAX)
        self.assertEqual(self.req("GET", "/", auth="admin:s3cret")[0], 429)

    def test_requests_without_credentials_do_not_lock_out(self):
        os.environ["DASHBOARD_PASS"] = "s3cret"
        for _ in range(ss._AUTH_FAIL_MAX + 3):
            self.assertEqual(self.req("GET", "/")[0], 401)
        self.assertEqual(self.req("GET", "/", auth="admin:s3cret")[0], 200)

    # --- filters page ----------------------------------------------------
    def test_filter_previews_submit_to_their_result(self):
        """Each preview button targets the anchor of the result it produces (#54)."""
        orig = ss._get_mailbox_configs, ss._fetch_spam_headers
        ss._get_mailbox_configs = lambda: [{"email_address": EMAIL}]
        try:
            nonce = shared.get_or_create_nonce(EMAIL, shared.PURPOSE_FILTERS)
            token = shared.sign_mgmt_token(self.secret, shared.PURPOSE_FILTERS, EMAIL, nonce)
            url = "/filters?" + urllib.parse.urlencode({"email": EMAIL, "token": token})
            headers = [{"from": "a@good.com", "subject": "hi"}]
            for action, prefix, anchor in (("preview", "", "preview-result"),
                                           ("preview_allowlist", "al_", "allowlist-preview-result")):
                page = self.req("GET", url)[2]
                self.assertRegex(page, f"value='{action}' formaction='[^']+#{anchor}'")
                self.assertNotIn(f"id='{anchor}'", page)
                form = {"action": action, prefix + "rule_type": "sender_domain", prefix + "value": "good.com"}
                for result, text in (((headers, None), "Preview: 1 email(s)"),
                                     (([], None), "Preview: 0 email(s)"),
                                     ((None, "IMAP down"), "Preview failed: IMAP down")):
                    ss._fetch_spam_headers = lambda email, limit=300, result=result: result
                    status, _, page = self.req("POST", url, form=form)
                    self.assertEqual(status, 200)
                    self.assertEqual(page.count(f"id='{anchor}'"), 1)
                    self.assertIn(text, page)
        finally:
            ss._get_mailbox_configs, ss._fetch_spam_headers = orig


if __name__ == "__main__":
    unittest.main()
