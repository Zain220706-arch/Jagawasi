"""Knowledge base: every check ID -> severity, attacker story, fix, framework mapping.
Keeping this separate from the checks makes the risk logic transparent and auditable."""

ISO = {
    "A.5.14": "Information transfer",
    "A.6.8": "Information security event reporting",
    "A.8.5": "Secure authentication",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management",
    "A.8.20": "Networks security",
    "A.8.24": "Use of cryptography",
    "A.8.26": "Application security requirements",
}

KB = {
    "NET-HTTPS": dict(
        title="Site is served over HTTPS", severity="critical", category="Transport Security",
        story="Anyone on the same Wi-Fi or network path can read or alter traffic, steal sessions and inject malicious content.",
        remediation="Serve the whole site over HTTPS with a valid certificate (e.g. Let's Encrypt).",
        snippet="# nginx\nlisten 443 ssl http2;\nssl_certificate     /etc/letsencrypt/live/example/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/example/privkey.pem;",
        owasp=["A02:2021 Cryptographic Failures"], iso=["A.8.24", "A.5.14"], cis=["3.10"]),
    "NET-REDIRECT": dict(
        title="HTTP redirects to HTTPS", severity="high", category="Transport Security",
        story="Users who type the plain http:// address stay on an unencrypted connection and can be downgraded or hijacked.",
        remediation="Redirect all port-80 traffic to HTTPS with a permanent redirect.",
        snippet="# nginx\nserver { listen 80; return 301 https://$host$request_uri; }",
        owasp=["A02:2021 Cryptographic Failures"], iso=["A.8.24", "A.8.20"], cis=["3.10"]),
    "TLS-CERT-VALID": dict(
        title="TLS certificate is valid and trusted", severity="critical", category="Transport Security",
        story="Browsers show warnings and users learn to click through them, which makes man-in-the-middle attacks invisible.",
        remediation="Install a certificate from a trusted CA that matches the hostname and includes the full chain.",
        snippet="sudo certbot --nginx -d example.com -d www.example.com",
        owasp=["A02:2021 Cryptographic Failures"], iso=["A.8.24"], cis=["3.10"]),
    "TLS-CERT-EXPIRY": dict(
        title="TLS certificate is not close to expiry", severity="medium", category="Transport Security",
        story="An expired certificate takes the service down for users and trains them to ignore security warnings.",
        remediation="Automate renewal and alert at least 30 days before expiry.",
        snippet="sudo certbot renew --dry-run   # test automatic renewal",
        owasp=["A02:2021 Cryptographic Failures"], iso=["A.8.24", "A.8.8"], cis=["3.10"]),
    "TLS-VERSION": dict(
        title="Modern TLS version (1.2 or 1.3)", severity="high", category="Transport Security",
        story="Legacy protocol versions have known weaknesses that allow traffic decryption or downgrade attacks.",
        remediation="Disable TLS 1.0/1.1 and SSLv3; allow only TLS 1.2 and 1.3.",
        snippet="# nginx\nssl_protocols TLSv1.2 TLSv1.3;",
        owasp=["A02:2021 Cryptographic Failures"], iso=["A.8.24"], cis=["3.10"]),
    "HDR-HSTS": dict(
        title="Strict-Transport-Security (HSTS)", severity="high", category="Browser Hardening",
        story="Without HSTS, a browser can be tricked into the first request over HTTP (SSL-stripping) even if HTTPS exists.",
        remediation="Send HSTS with max-age of at least 180 days; add includeSubDomains once all subdomains support HTTPS.",
        snippet='add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        owasp=["A02:2021 Cryptographic Failures", "A05:2021 Security Misconfiguration"], iso=["A.8.24", "A.8.9"], cis=["4.1"]),
    "HDR-CSP": dict(
        title="Content-Security-Policy without unsafe directives", severity="medium", category="Browser Hardening",
        story="If an XSS bug exists, an attacker's script runs freely: it can steal sessions or rewrite the page. CSP limits the damage.",
        remediation="Define a CSP that whitelists script sources and avoids 'unsafe-inline' / 'unsafe-eval'.",
        snippet="add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'\" always;",
        owasp=["A03:2021 Injection (XSS)", "A05:2021 Security Misconfiguration"], iso=["A.8.26", "A.8.9"], cis=["16.1"]),
    "HDR-XFO": dict(
        title="Clickjacking protection (X-Frame-Options / frame-ancestors)", severity="medium", category="Browser Hardening",
        story="Attackers can embed the site in an invisible frame and trick users into clicking buttons they cannot see.",
        remediation="Send X-Frame-Options: DENY (or SAMEORIGIN) or a CSP frame-ancestors directive.",
        snippet="add_header X-Frame-Options \"DENY\" always;",
        owasp=["A05:2021 Security Misconfiguration"], iso=["A.8.9", "A.8.26"], cis=["4.1"]),
    "HDR-XCTO": dict(
        title="X-Content-Type-Options: nosniff", severity="low", category="Browser Hardening",
        story="Browsers may guess file types and execute an uploaded file as a script (MIME sniffing).",
        remediation="Send X-Content-Type-Options: nosniff on all responses.",
        snippet="add_header X-Content-Type-Options \"nosniff\" always;",
        owasp=["A05:2021 Security Misconfiguration"], iso=["A.8.9"], cis=["4.1"]),
    "HDR-REFERRER": dict(
        title="Referrer-Policy", severity="low", category="Browser Hardening",
        story="Full URLs (possibly containing tokens or IDs) leak to third-party sites through the Referer header.",
        remediation="Set Referrer-Policy to strict-origin-when-cross-origin or stricter.",
        snippet="add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
        owasp=["A05:2021 Security Misconfiguration"], iso=["A.8.9", "A.5.14"], cis=["4.1"]),
    "HDR-PERMISSIONS": dict(
        title="Permissions-Policy", severity="low", category="Browser Hardening",
        story="Embedded content can request camera, microphone or geolocation access unless explicitly restricted.",
        remediation="Disable browser features the site does not need.",
        snippet="add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;",
        owasp=["A05:2021 Security Misconfiguration"], iso=["A.8.9"], cis=["4.1"]),
    "COOKIE-SECURE": dict(
        title="Cookies set the Secure flag", severity="high", category="Session Security",
        story="Cookies without Secure can be sent over plain HTTP and captured on the network, enabling session hijacking.",
        remediation="Add the Secure attribute to every cookie.",
        snippet="Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax",
        owasp=["A02:2021 Cryptographic Failures", "A07:2021 Identification and Authentication Failures"], iso=["A.8.5", "A.8.24"], cis=["3.10"]),
    "COOKIE-HTTPONLY": dict(
        title="Cookies set the HttpOnly flag", severity="medium", category="Session Security",
        story="JavaScript (including injected scripts) can read the cookie and send the session to an attacker.",
        remediation="Add HttpOnly to session and authentication cookies.",
        snippet="Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax",
        owasp=["A07:2021 Identification and Authentication Failures"], iso=["A.8.5", "A.8.26"], cis=["16.1"]),
    "COOKIE-SAMESITE": dict(
        title="Cookies set the SameSite attribute", severity="medium", category="Session Security",
        story="Other sites can make the browser send the cookie with forged requests (CSRF).",
        remediation="Use SameSite=Lax (default) or Strict for session cookies.",
        snippet="Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax",
        owasp=["A01:2021 Broken Access Control", "A07:2021 Identification and Authentication Failures"], iso=["A.8.5", "A.8.26"], cis=["16.1"]),
    "INFO-SERVER": dict(
        title="Server header does not reveal a version", severity="low", category="Information Disclosure",
        story="Exact software versions let attackers pick known exploits without any guesswork.",
        remediation="Remove the version from the Server header.",
        snippet="# nginx\nserver_tokens off;\n# apache\nServerTokens Prod",
        owasp=["A05:2021 Security Misconfiguration", "A06:2021 Vulnerable and Outdated Components"], iso=["A.8.9", "A.8.8"], cis=["4.1", "7.1"]),
    "INFO-POWEREDBY": dict(
        title="X-Powered-By header is not exposed", severity="low", category="Information Disclosure",
        story="Reveals the backend technology stack and version, which narrows down the attacker's research.",
        remediation="Remove the X-Powered-By header at the framework or proxy level.",
        snippet="# nginx\nproxy_hide_header X-Powered-By;",
        owasp=["A05:2021 Security Misconfiguration"], iso=["A.8.9"], cis=["4.1"]),
    "WEB-SECURITYTXT": dict(
        title="security.txt vulnerability disclosure contact", severity="info", category="Governance",
        story="Researchers who find a flaw have no official channel, so reports are lost or disclosed publicly.",
        remediation="Publish /.well-known/security.txt with Contact and Expires fields (RFC 9116).",
        snippet="Contact: mailto:security@example.com\nExpires: 2027-12-31T00:00:00Z",
        owasp=["A05:2021 Security Misconfiguration"], iso=["A.6.8"], cis=["7.1"]),
}
