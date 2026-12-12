Sentinel

Sentinel is a Python tool that checks the security settings of a website and explains what is missing or weak.

It looks at four things: HTTP security headers, cookies, the TLS certificate, and whether the plain http:// address sends visitors to https://. For every problem it finds, it shows the evidence, why it matters, how serious it is, and how to fix it. It also saves an HTML report.

Sentinel does not use AI. It follows simple written rules, listed below. This means every result can be explained and checked.

Important: only scan websites that you own or that you have written permission to test. Sentinel asks you to confirm this before every scan.

What it checks
Security headers

A server can send small instructions to the browser called HTTP headers. Sentinel looks for these five:

Strict-Transport-Security (HSTS): tells the browser to always use HTTPS with this site. Missing is Medium.
Content-Security-Policy (CSP): controls which scripts and resources a page may load. Missing is Medium.
X-Frame-Options: stops other sites from showing this page in a hidden frame (clickjacking). Missing is Low.
X-Content-Type-Options: stops the browser from guessing file types. Missing is Low.
Referrer-Policy: controls how much of the page address is shared with other sites. Missing is Low.

One special rule: a site can stop framing with the frame-ancestors part of CSP instead of X-Frame-Options. If it does, Sentinel does not say that X-Frame-Options is missing.

HSTS quality

Having the HSTS header is not enough if its value is weak. Sentinel gives a Low finding when:

max-age is shorter than one year (31,536,000 seconds), or
the header has no valid max-age.
Cookies

For every cookie, Sentinel checks three flags:

Secure: the cookie is only sent over HTTPS.
HttpOnly: scripts on the page cannot read the cookie.
SameSite: other sites cannot easily make the browser send the cookie.

Cookie names that contain sess, sid, token or auth are treated as login cookies. For them, a missing Secure or HttpOnly flag is Medium. For other cookies it is Low. A missing SameSite is always Low. Sentinel only shows the name of a cookie, never its value.

TLS certificate
If the site is served over HTTP and not HTTPS, it is a Medium finding.
If the certificate fails verification (expired, wrong name, or not trusted), it is a High finding.
If Sentinel cannot finish the TLS connection, it is a Medium finding.
If the certificate expires in less than 14 days, it is High. If it expires in less than 30 days, it is Medium.
Every scan also shows an Info line with the protocol version, the issuer, and the days left.
HTTP to HTTPS redirect

Sentinel opens the plain http:// address and follows the redirects. If the visitor does not end on an https:// address, it is a Medium finding. If the site does not answer on plain http, or the address uses a custom port, Sentinel says nothing, because it cannot tell.

Severity levels
High: a serious problem. Fix it first.
Medium: a weakness that should be fixed.
Low: a small weakness, or a missing extra protection.
Info: facts that need no action.

These levels are my own rules. They are not an official standard.

How it works
You type a website address.
Sentinel checks that the address is valid. It adds https:// if you forget it, and it rejects bad input.
It asks you to confirm that you have permission to scan the site.
It downloads the page with one normal request, like a browser does.
It checks the headers, the HSTS value, the cookies, the TLS certificate, and the redirect.
It sorts the findings, with the most serious first, and prints them.
It saves an HTML report, for example report_github.com.html.

If the page cannot be downloaded because of a certificate problem, Sentinel still checks the certificate and reports what it finds.

Install and run

You need Python 3.

git clone https://github.com/HamnaSaghir/Sentinel.git
cd Sentinel
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python main.py

Type the website address when asked, and answer yes to the permission question.

Tests
pytest -v

There are 30 automatic tests. They use made-up data, so they do not need the internet. They check:

the header rules, including the frame-ancestors rule
the HSTS rule, including the exact edge at one year
the cookie rules, including that a cookie value never appears in a finding
the address checker
the sorting of findings
the HTTP and redirect rules that do not need the network

The tests do not cover the parts that need the internet or files: downloading a page, the real TLS connection, the real redirect request, and writing the report. I checked those by hand. I compared the cookie finding with the browser's developer tools, and I compared the certificate issuer and expiry date with the openssl s_client command. Checked against test sites.the self-signed and wrong-host sites give a High finding, and OpenSSL agrees that expired.badssl.com has an expired certificate.



Sample report

Sentinel report

Limits
It scans one address at a time. Different pages of a site can send different headers.
It only sees the cookies that a visitor who is not logged in receives.
For most headers, it checks that the header exists. It checks the value only for HSTS.
Guessing login cookies from their names is a rule of thumb, and it can be wrong.
The TLS check reports the version that was agreed in the connection. It does not test which older versions a server still accepts.
It does not scan ports and does not use Nmap. It only reads what a normal browser request receives.
A missing header is a weakness in the setup. It is not proof that the site can be attacked.
The severity levels are my own rules, and this is not a full security audit.

Background reading


I read these papers, and they gave me ideas for the tool:

Roth et al., "Complex Security Policy? A Longitudinal Analysis of Deployed Content Security Policies" (NDSS 2020). I read the abstract, the introduction and the conclusion. It helped me with the frame-ancestors rule.
Kotzias et al., "Coming of Age: A Longitudinal Study of TLS Deployment" (IMC 2018). I read the authors' summary on the APNIC blog. It is the reason the report shows the TLS version.
Future work

These are ideas for later. I have not started them.

A simple local web page where you type a website and see the results, as another way to use the tool
Port and service checks (for example with Nmap), only for targets with written permission
A check for which older TLS versions a server still accepts
A local test server that I control, for automatic tests of the network parts
Plain-English explanations for people who are not security experts
Author

Hamna Sagheer. Sentinel is a learning project.
