from main import (
    check_security_headers,
    check_hsts_quality,
    check_cookies,
    check_tls,
    validate_url,
    make_finding,
    severity_rank,
    evaluate_redirect,
    check_http_redirect
)
def issues(findings):
    return [f["issue"] for f in findings]


ALL_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def test_redirect_to_https_is_fine():
    assert evaluate_redirect("https://github.com/", 200) == []


def test_staying_on_http_is_reported():
    result = evaluate_redirect("http://example.com/", 200)
    assert issues(result) == ["HTTP does not redirect to HTTPS"]


def test_redirect_check_skips_http_targets():
    assert check_http_redirect("http://localhost:8000") == []


def test_redirect_check_skips_custom_https_port():
    assert check_http_redirect("https://example.com:8443") == []




def test_all_headers_present_gives_no_findings():
    assert check_security_headers(ALL_HEADERS) == []


def test_empty_headers_gives_five_findings():
    assert len(check_security_headers({})) == 5


def test_missing_hsts_is_reported():
    headers = dict(ALL_HEADERS)
    del headers["Strict-Transport-Security"]
    assert issues(check_security_headers(headers)) == ["Missing Strict-Transport-Security"]


def test_frame_ancestors_replaces_x_frame_options():
    headers = dict(ALL_HEADERS)
    del headers["X-Frame-Options"]
    headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    assert check_security_headers(headers) == []


def test_x_frame_options_missing_without_frame_ancestors():
    headers = dict(ALL_HEADERS)
    del headers["X-Frame-Options"]
    assert issues(check_security_headers(headers)) == ["Missing X-Frame-Options"]



def test_hsts_missing_gives_no_quality_finding():
    assert check_hsts_quality({}) == []


def test_hsts_short_max_age_is_reported():
    result = check_hsts_quality({"Strict-Transport-Security": "max-age=300"})
    assert issues(result) == ["HSTS max-age is short"]


def test_hsts_exactly_one_year_is_fine():
    assert check_hsts_quality({"Strict-Transport-Security": "max-age=31536000"}) == []


def test_hsts_one_second_short_is_reported():
    result = check_hsts_quality({"Strict-Transport-Security": "max-age=31535999"})
    assert issues(result) == ["HSTS max-age is short"]


def test_hsts_uppercase_name_still_works():
    result = check_hsts_quality({"Strict-Transport-Security": "MAX-AGE=300"})
    assert issues(result) == ["HSTS max-age is short"]


def test_hsts_without_max_age_is_reported():
    result = check_hsts_quality({"Strict-Transport-Security": "includeSubDomains"})
    assert issues(result) == ["HSTS header has no valid max-age"]




def test_cookie_with_all_flags_gives_no_findings():
    lines = ["_gh_sess=abc; path=/; HttpOnly; secure; SameSite=Lax"]
    assert check_cookies(lines) == []


def test_plain_cookie_gets_three_low_findings():
    result = check_cookies(["color_mode=dark; path=/"])
    assert len(result) == 3
    assert [f["severity"] for f in result] == ["Low", "Low", "Low"]


def test_session_cookie_is_judged_more_strictly():
    result = check_cookies(["session_id=abc"])
    assert [f["severity"] for f in result] == ["Medium", "Medium", "Low"]


def test_only_httponly_missing():
    result = check_cookies(["_octo=GH1.1; path=/; secure; SameSite=Lax"])
    assert issues(result) == ["Cookie '_octo' has no HttpOnly flag"]


def test_cookie_value_never_appears_in_findings():
    result = check_cookies(["session_id=supersecret123"])
    for f in result:
        assert "supersecret123" not in str(f)


def test_every_cookie_is_checked_not_only_the_first():
    lines = ["a=1; secure; HttpOnly; SameSite=Lax", "b=2"]
    result = check_cookies(lines)
    assert len(result) == 3




def test_validator_adds_https():
    assert validate_url("github.com") == ("https://github.com", None)


def test_validator_accepts_localhost_with_port():
    assert validate_url("http://localhost:8000") == ("http://localhost:8000", None)


def test_validator_rejects_empty():
    url, error = validate_url("   ")
    assert url is None
    assert error is not None


def test_validator_rejects_spaces():
    url, error = validate_url("my site.com")
    assert url is None


def test_validator_rejects_ftp():
    url, error = validate_url("ftp://x.com")
    assert url is None


def test_validator_rejects_missing_host():
    url, error = validate_url("https://")
    assert url is None


def test_validator_rejects_bad_port():
    url, error = validate_url("https://example.com:abc")
    assert url is None



def test_severity_sorting_puts_high_first_and_info_last():
    findings = [
        make_finding("a", "Info", "", "", ""),
        make_finding("b", "High", "", "", ""),
        make_finding("c", "Low", "", "", ""),
    ]
    findings.sort(key=severity_rank)
    assert [f["severity"] for f in findings] == ["High", "Low", "Info"]


def test_http_address_gives_medium_finding():
    result = check_tls("http://localhost:8000")
    assert len(result) == 1
    assert result[0]["severity"] == "Medium"