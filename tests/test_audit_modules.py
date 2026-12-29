import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import audit_headers
import cache
import content
import cors
import csp
import cookies
import fingerprint
import headers
import methods
import report
import redirects
import tls
from architecture import HistoryStore, safe_target
from risk import calculate


class _RawHeaders:
    def __init__(self, values=()):
        self.values = list(values)

    def getlist(self, name):
        return self.values if name.lower() == "set-cookie" else []


class _Response:
    def __init__(self, url, status=200, headers=None, cookies=(), body=b"", history=()):
        self.url = url
        self.status_code = status
        self.headers = headers or {}
        self.raw = type("Raw", (), {"headers": _RawHeaders(cookies)})()
        self.body = body
        self.history = list(history)
        self.closed = False

    def iter_content(self, chunk_size=1):
        yield self.body[:chunk_size]

    def close(self):
        self.closed = True


class AuditModuleTests(unittest.TestCase):
    def test_csp_parser_preserves_directive_values_and_flags_weak_sources(self):
        policy = "default-src 'self'; script-src 'unsafe-inline' *.example.test; object-src 'none'"
        directives = csp.parse(policy)
        findings, _ = csp.analyze({"Content-Security-Policy": policy}, "https://site.test/")
        descriptions = [item.description for item in findings]
        self.assertEqual(directives["object-src"], ("'none'",))
        self.assertTrue(any("unsafe-inline" in item for item in descriptions))
        self.assertTrue(any("wildcard" in item for item in descriptions))

    def test_posture_analyzers_cover_headers_cors_cache_content_tls_and_fingerprint(self):
        target = "https://site.test/"
        weak_headers = {
            "Content-Security-Policy": "default-src *",
            "Access-Control-Allow-Origin": "*",
            "Cache-Control": "public",
            "Content-Type": "text/html",
            "Server": "example/1.0",
            "X-Powered-By": "framework",
        }
        found = []
        found.extend(headers.analyze(weak_headers, target, True))
        found.extend(csp.analyze(weak_headers, target)[0])
        found.extend(cors.analyze(weak_headers, target))
        found.extend(cache.analyze(weak_headers, target))
        found.extend(content.analyze(weak_headers, target))
        found.extend(tls.analyze({"https": True, "certificate_days_remaining": 12}, weak_headers, target))
        fingerprint_findings, hints = fingerprint.analyze(
            weak_headers, target, b'<meta name="generator" content="PublicCMS">'
        )
        found.extend(fingerprint_findings)
        descriptions = [item.description.lower() for item in found]
        self.assertTrue(any("csp" in item for item in descriptions))
        self.assertTrue(any("cors" in item for item in descriptions))
        self.assertTrue(any("cache" in item for item in descriptions))
        self.assertTrue(any("content-type" in item for item in descriptions))
        self.assertTrue(any("certificado" in item for item in descriptions))
        self.assertTrue(any("sinais públicos" in item for item in descriptions))
        self.assertTrue(any("PublicCMS" in item for item in hints))
        self.assertTrue(all(item.evidence and item.recommendation for item in found))

    def test_redirect_statuses_and_hsts_https_gating(self):
        findings, chain = redirects.analyze(
            "http://site.test/",
            "https://site.test/",
            [("http://site.test/", 301, "https://site.test/")],
            200,
        )
        self.assertEqual(chain[0]["status_code"], 301)
        self.assertTrue(any("HTTP para HTTPS" in item.description for item in findings))
        https_findings = tls.analyze(
            {"https": True}, {"Strict-Transport-Security": "max-age=60"}, "https://site.test/"
        )
        http_findings = tls.analyze(
            {"https": False}, {"Strict-Transport-Security": "max-age=60"}, "http://site.test/"
        )
        self.assertTrue(any("HSTS" in item.description for item in https_findings))
        self.assertFalse(any("HSTS" in item.description for item in http_findings))

    def test_cookies_detect_prefix_flags_duplicates_and_session_state(self):
        values = [
            "__Host-session=one; HttpOnly; SameSite=Lax; Path=/",
            "__Host-session=two; Secure; HttpOnly; SameSite=Lax; Path=/",
            "pref=dark; Secure; HttpOnly; SameSite=Strict; Max-Age=3600",
        ]
        findings, records = cookies.analyze(values, "https://site.test/")
        self.assertTrue(any("prefixo __Host-" in item.description for item in findings))
        self.assertTrue(any("duplicado" in item.description for item in findings))
        self.assertTrue(records[0]["session_cookie"])
        self.assertTrue(records[2]["persistent"])
        self.assertNotIn("raw", records[0])

    def test_methods_only_sends_head_and_options_and_never_trace(self):
        seen = []

        class ProbeResponse:
            status_code = 200
            headers = {"Allow": "GET, HEAD, OPTIONS, TRACE"}

            def close(self):
                self.closed = True

        responses = []

        def request(method, url, **kwargs):
            seen.append((method, url, kwargs))
            response = ProbeResponse()
            response.closed = False
            responses.append(response)
            return response

        with patch.object(methods.requests, "request", side_effect=request):
            findings, info = methods.probe("https://site.test/", "site.test", 2.0)
        self.assertEqual([item[0] for item in seen], ["HEAD", "OPTIONS"])
        self.assertTrue(all(item[1] == "https://site.test/" for item in seen))
        self.assertTrue(all(item[2]["allow_redirects"] is False for item in seen))
        self.assertTrue(all(response.closed for response in responses))
        self.assertIn("TRACE", info["advertised_methods"])
        self.assertTrue(any("TRACE" in item.description for item in findings))

    def test_full_audit_stops_additional_requests_after_hostname_change(self):
        response = _Response(
            "https://elsewhere.test/",
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
            },
        )
        with (
            patch.object(audit_headers.requests, "get", return_value=response) as get,
            patch.object(audit_headers.requests, "request") as request,
            patch("audit_headers._print_report"),
        ):
            result = audit_headers._audit_url_impl("https://owned.test/")
        self.assertEqual(get.call_count, 1)
        request.assert_not_called()
        self.assertTrue(response.closed)
        self.assertEqual(result["paths"], [])
        self.assertTrue(result["scope_warning"])
        json.dumps(result)

    def test_same_hostname_uses_get_head_options_and_redacts_cookie_values(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
            "Cache-Control": "no-store",
            "Content-Type": "text/html; charset=utf-8",
            "Set-Cookie": "session=do-not-export; Path=/",
        }
        root = _Response(
            "https://owned.test/",
            headers=headers,
            cookies=["session=do-not-export; Path=/"],
            body=b"<html><meta name='generator' content='sample'></html>",
        )
        path_responses = [
            _Response("https://owned.test/.env", body=b"SECRET=hidden"),
            _Response("https://owned.test/.git/HEAD", status=403),
            _Response("https://owned.test/robots.txt", body=b"User-agent: *"),
            _Response("https://owned.test/openapi.json", body=b'{"openapi":"3"}'),
        ]
        get_calls = []
        method_calls = []

        def fake_get(url, **kwargs):
            get_calls.append((url, kwargs))
            return root if len(get_calls) == 1 else path_responses[len(get_calls) - 2]

        class MethodResponse:
            status_code = 200
            headers = {"Allow": "GET, HEAD, OPTIONS"}

            def close(self):
                self.closed = True

        method_responses = []

        def fake_method(method, url, **kwargs):
            method_calls.append((method, url, kwargs))
            result = MethodResponse()
            result.closed = False
            method_responses.append(result)
            return result

        with (
            patch.object(audit_headers.requests, "get", side_effect=fake_get),
            patch.object(methods.requests, "request", side_effect=fake_method),
            patch("audit_headers._print_report"),
        ):
            result = audit_headers._audit_url_impl("https://owned.test/")
        self.assertEqual(len(get_calls), 5)
        self.assertEqual([item[0] for item in method_calls], ["HEAD", "OPTIONS"])
        self.assertTrue(all(item[1] == "https://owned.test/" for item in method_calls))
        self.assertTrue(all(item[2]["allow_redirects"] is False for item in method_calls))
        self.assertTrue(all(call[1]["stream"] and call[1]["verify"] for call in get_calls))
        self.assertTrue(all(item.closed for item in [root, *path_responses, *method_responses]))
        self.assertNotIn("do-not-export", json.dumps(result))
        self.assertEqual(
            result["headers"]["Set-Cookie"],
            "[redigido; detalhes analisados na seção cookies]",
        )
        self.assertLessEqual(result["modules"]["content_preview_bytes_read"], 4096)
        self.assertLessEqual(result["paths"][0]["preview_bytes_read"], 512)
        required = {
            "description",
            "evidence",
            "severity",
            "impact",
            "recommendation",
            "owasp",
            "cwe",
        }
        self.assertTrue(required.issubset(result["findings"][0]))
        json.dumps(result, ensure_ascii=False)

    def test_risk_and_report_exports_are_serializable(self):
        findings = [
            {
                "severity": "Alto",
                "description": "CSP insegura",
                "evidence": "unsafe-eval",
                "impact": "Reduz mitigação",
                "recommendation": "Remover",
                "owasp": ["OWASP ASVS"],
                "cwe": ["CWE-693"],
                "cvss_estimate": 7.0,
                "category": "csp",
            }
        ]
        audit = {"target_url": "https://site.test/", "findings": findings, "risk": calculate(findings)}
        self.assertEqual(audit["risk"]["level"], "Atenção")
        self.assertTrue(report.to_json(audit).startswith("{"))
        self.assertIn("CWE-693", report.to_csv(audit))
        self.assertIn("<table>", report.to_html(audit))
        self.assertTrue(report.to_pdf(audit).startswith(b"%PDF-1.4"))

    def test_history_stores_only_hostname_and_summary(self):
        with TemporaryDirectory() as directory:
            store = HistoryStore(Path(directory) / "history.json")
            records = store.add(
                {
                    "target_url": "https://user:password@site.test/private?q=secret",
                    "risk": {"level": "Moderado", "score": 12},
                    "findings": [{"description": "must not persist"}],
                }
            )
            self.assertEqual(records[0]["target"], "https://site.test")
            self.assertNotIn("private", json.dumps(records))
            self.assertNotIn("password", json.dumps(records))
            self.assertEqual(safe_target("https://site.test/path"), "https://site.test")


if __name__ == "__main__":
    unittest.main()
