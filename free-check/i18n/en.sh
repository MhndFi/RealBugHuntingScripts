# English catalog for free-check.sh.
# A Hebrew catalog is a copy of this file (i18n/he.sh) with the same keys
# and translated values. Keep every {placeholder} intact.

declare -A I18N=(
  [tool.name]="Free website check"
  [severity.High]="High"
  [severity.Medium]="Medium"
  [severity.Low]="Low"
  [severity.Info]="Info"
  [severity.help]="High: fix first. Medium: fix soon. Low: fix when convenient. Info: a note, with no change required."

  [report.title]="Free website check for {domain}"
  [report.checked]="Checked"
  [report.site]="Site"
  [report.result]="Result"
  [report.promise]="This check only read public pages, response headers, the certificate, and DNS records. It used about one page request per second. It did not guess passwords, try hidden folders from a word list, or change the site."
  [report.counts]="{high} high, {medium} medium, {low} low, {info} notes."
  [report.section.action]="Items to look at"
  [report.section.notes]="Notes"
  [report.section.none]="None."
  [report.section.looked]="What this check looked at"
  [report.section.requests]="Requests this check made"
  [report.what.means]="What this means"
  [report.how.fix]="How to fix"
  [report.what.saw]="What we saw"
  [report.footer]="This is a short public check for a site owner. It is a starting point for a conversation with the person who hosts the site. It is a limited look at one homepage plus a few well-known addresses."
  [fix.none]="No action needed."

  [verdict.high]="Please start with the high items. Those are the ones that can expose data or make a browser show a warning."
  [verdict.medium]="The medium items are worth fixing soon. The rest of the list is smaller."
  [verdict.low]="The site looks in good shape from this public check. The small items below can wait for a normal update."
  [verdict.clear]="Nothing in this check needs a fix. The notes below record what is already in place."

  [looked.headers]="Security headers on the homepage (HTTPS lock-in, content policy, framing, content type, referrer, permissions)."
  [looked.version]="Whether the server advertises a software version number."
  [looked.redirect]="Whether typing the site with http:// sends people to https://."
  [looked.tls]="Certificate validity, issuer, expiry, hostname match, and support for old TLS versions."
  [looked.dns]="Mail and DNS records: SPF, DMARC, DKIM, CAA, DNSSEC, and MX."
  [looked.public]="robots.txt, sitemap.xml, and /.well-known/security.txt."
  [looked.sensitive]="A short fixed list of sensitive file names, one request each, with a content check so a generic error page is not treated as a leaked file."
  [looked.cms]="Homepage hints of a common site builder or version."
  [looked.mixed]="Homepage images, scripts, and styles loaded over plain HTTP."
  [looked.cookies]="Cookie flags on cookies set by the homepage response."

  [check.error.title]="One part of the check stopped early"
  [check.error.meaning]="The rest of the report is still usable. The part named below hit an unexpected error on this computer."
  [check.error.fix]="Run the check again. If the same part stops, the person who runs the tool can look at the raw notes saved next to the report."
  [check.error.evidence]="Part: {check}."

  [redirect.https.ok.title]="Visitors who type http are sent to the encrypted site"
  [redirect.https.ok.meaning]="A request to the plain http address receives a redirect to https. That keeps everyday visitors on the encrypted copy of the site."
  [redirect.https.ok.evidence]="http://{domain}/ returned status {status} with a redirect to {location}."

  [redirect.https.missing.title]="The plain http address returns the page itself"
  [redirect.https.missing.meaning]="Someone who types http:// in front of the site name gets the page without encryption. On shared wifi, other people on that network can read or change that traffic. The encrypted https address can still work at the same time."
  [redirect.https.missing.fix]="Ask the host to answer port 80 with a permanent redirect to the https address. A common status for that redirect is 301."
  [redirect.https.missing.evidence]="http://{domain}/ returned status {status} and did not redirect to https."

  [redirect.https.downgrade.title]="The site redirects people from https to an unencrypted address"
  [redirect.https.downgrade.meaning]="The encrypted homepage sends visitors to an http address. Browsers then load the site without encryption."
  [redirect.https.downgrade.fix]="Ask the host or developer to keep every redirect on https, and to send http visitors to https."
  [redirect.https.downgrade.evidence]="The homepage redirected to {location}."

  [redirect.http.closed.title]="Nothing answered on plain http"
  [redirect.http.closed.meaning]="Port 80 did not return a page. Visitors who use https still reach the site. Visitors who type http may see a browser error until the host adds a redirect."
  [redirect.http.closed.fix]="Optional: ask the host to open port 80 only to redirect people to https."
  [redirect.http.closed.evidence]="The request to http://{domain}/ did not complete ({detail})."

  [redirect.http.other.title]="Plain http did not redirect to https"
  [redirect.http.other.meaning]="Port 80 answered with status {status}. That response is not a redirect to the encrypted site."
  [redirect.http.other.fix]="Ask the host to answer port 80 with a redirect to https."
  [redirect.http.other.evidence]="http://{domain}/ returned status {status}. Location: {location}."

  [header.hsts.ok.title]="Browsers are told to keep using the encrypted site"
  [header.hsts.ok.meaning]="The homepage sends a Strict-Transport-Security header, often called HSTS. After one good visit, the browser uses https for this site for the period in that header."
  [header.hsts.ok.evidence]="Strict-Transport-Security: {value}"

  [header.hsts.short.title]="The HTTPS lock-in time is very short"
  [header.hsts.short.meaning]="HSTS is present, and the time it lasts (max-age) is under six months. Browsers will forget the instruction sooner than they would with a longer value."
  [header.hsts.short.fix]="Ask the developer to raise max-age to at least 15552000 (about six months) after confirming every part of the site works on https."
  [header.hsts.short.evidence]="Strict-Transport-Security: {value}"

  [header.hsts.missing.title]="Browsers are not told to stick to the encrypted site"
  [header.hsts.missing.meaning]="The homepage has no Strict-Transport-Security header. A browser may still try the plain http address on a later visit. On shared wifi, that first request can be tampered with."
  [header.hsts.missing.fix]="After https works on the whole site, ask the host to send this header: Strict-Transport-Security: max-age=15552000; includeSubDomains"
  [header.hsts.missing.evidence]="The homepage response did not include a Strict-Transport-Security header."

  [header.csp.ok.title]="A content security policy is set"
  [header.csp.ok.meaning]="The homepage sends Content-Security-Policy. That header tells the browser which scripts, styles, and frames are allowed to load."
  [header.csp.ok.evidence]="Content-Security-Policy: {value}"

  [header.csp.inline.title]="A content security policy is set, and inline scripts are still allowed"
  [header.csp.inline.meaning]="The homepage sends Content-Security-Policy, so the browser has a list of allowed sources. The script rule still contains unsafe-inline, which allows scripts written directly in the page. Sites that use a tag manager often keep that setting. The rest of the policy can still limit where scripts come from."
  [header.csp.inline.fix]="No urgent change. When the site is next updated, the developer can try removing unsafe-inline from script-src if the pages still work."
  [header.csp.inline.evidence]="Content-Security-Policy: {value}"

  [header.csp.missing.title]="The browser has no content security policy"
  [header.csp.missing.meaning]="The homepage has no Content-Security-Policy header. That header is how a site tells the browser which scripts are allowed. Many small sites ship without one. Adding one reduces the damage if untrusted script is ever injected into a page."
  [header.csp.missing.fix]="Ask the developer to add a Content-Security-Policy that matches how the site is built. A copied policy from another site can break pages, so it needs to be written for this site."
  [header.csp.missing.evidence]="The homepage response did not include a Content-Security-Policy header."

  [header.frame.ok.title]="Other sites are discouraged from framing this page"
  [header.frame.ok.meaning]="Framing is how another website can wrap your page inside its own page. The homepage already tells browsers to refuse that, which blocks a trick called clickjacking."
  [header.frame.ok.evidence]="{detail}"

  [header.frame.missing.title]="Other sites can frame this page"
  [header.frame.missing.meaning]="The homepage does not send X-Frame-Options, and the content security policy does not include frame-ancestors. Another website can embed this page in a frame and try to trick a visitor into clicking something they did not intend."
  [header.frame.missing.fix]="Ask the developer to send X-Frame-Options: DENY, or to add frame-ancestors 'none' to the Content-Security-Policy header."
  [header.frame.missing.evidence]="No X-Frame-Options header, and no frame-ancestors rule in Content-Security-Policy."

  [header.xcto.ok.title]="Browsers are told not to guess file types"
  [header.xcto.ok.meaning]="X-Content-Type-Options: nosniff tells browsers to trust the file type the server announces. That avoids a class of mistakes where a browser treats a file as a script."
  [header.xcto.ok.evidence]="X-Content-Type-Options: {value}"

  [header.xcto.missing.title]="Browsers may guess file types"
  [header.xcto.missing.meaning]="The homepage has no X-Content-Type-Options: nosniff header. Browsers can then guess what a file is, which occasionally turns an uploaded file into something the browser runs."
  [header.xcto.missing.fix]="Ask the host to send X-Content-Type-Options: nosniff on every response."
  [header.xcto.missing.evidence]="The homepage response did not include X-Content-Type-Options."

  [header.xcto.bad.title]="The content-type protection header is present with an unusual value"
  [header.xcto.bad.meaning]="X-Content-Type-Options is only effective with the value nosniff. The homepage sends a different value."
  [header.xcto.bad.fix]="Ask the host to send X-Content-Type-Options: nosniff."
  [header.xcto.bad.evidence]="X-Content-Type-Options: {value}"

  [header.referrer.ok.title]="The site limits what is shared when a visitor clicks away"
  [header.referrer.ok.meaning]="Referrer-Policy controls how much of the page address is sent to the next website when someone clicks a link. The current value is a tight, modern choice."
  [header.referrer.ok.evidence]="Referrer-Policy: {value}"

  [header.referrer.weak.title]="The referrer policy is the old browser default"
  [header.referrer.weak.meaning]="Referrer-Policy is set to no-referrer-when-downgrade. Browsers still send the full page address when the next site is also https."
  [header.referrer.weak.fix]="Ask the developer to use strict-origin-when-cross-origin, which sends only the site name to other websites."
  [header.referrer.weak.evidence]="Referrer-Policy: {value}"

  [header.referrer.bad.title]="The site sends the full page address to other websites"
  [header.referrer.bad.meaning]="Referrer-Policy is unsafe-url. The full address of the page, including anything after the question mark, is sent when a visitor clicks away."
  [header.referrer.bad.fix]="Ask the developer to replace it with strict-origin-when-cross-origin."
  [header.referrer.bad.evidence]="Referrer-Policy: {value}"

  [header.referrer.missing.title]="No referrer policy is set"
  [header.referrer.missing.meaning]="The homepage has no Referrer-Policy header. Browsers then use their own default, which may send the full page address to other sites."
  [header.referrer.missing.fix]="Ask the developer to send Referrer-Policy: strict-origin-when-cross-origin."
  [header.referrer.missing.evidence]="The homepage response did not include a Referrer-Policy header."

  [header.permissions.ok.title]="A permissions policy is set"
  [header.permissions.ok.meaning]="Permissions-Policy tells the browser which powerful features (camera, microphone, location, and similar) the page may use. Setting it limits those features to what the site actually needs."
  [header.permissions.ok.evidence]="{detail}"

  [header.permissions.missing.title]="No permissions policy is set"
  [header.permissions.missing.meaning]="The homepage has no Permissions-Policy header. Browsers still ask the visitor before using the camera or microphone. The header is an extra limit so embedded content cannot request those features."
  [header.permissions.missing.fix]="Ask the developer to send a Permissions-Policy header that turns off features the site does not use, for example camera=(), microphone=(), geolocation=()."
  [header.permissions.missing.evidence]="The homepage response did not include Permissions-Policy or the older Feature-Policy header."

  [header.version.leak.title]="The server advertises a software version"
  [header.version.leak.meaning]="A response header includes a product name and a version number. Attackers use that to look up known bugs for that exact version. Hiding the version does not fix those bugs, and showing it saves them a step."
  [header.version.leak.fix]="Ask the host to turn off version numbers in the Server and X-Powered-By headers. Update the software itself if the version is old."
  [header.version.leak.evidence]="{detail}"

  [header.version.clean.title]="No software version number is advertised in headers"
  [header.version.clean.meaning]="The homepage headers name the server software without a version, or they leave the server name out. That is the usual secure default."
  [header.version.clean.evidence]="{detail}"

  [tls.cert.ok.title]="The certificate is valid for this site"
  [tls.cert.ok.meaning]="The certificate is inside its dates, the name matches the site, and this computer trusted the issuer. Visitors should not see a certificate warning."
  [tls.cert.ok.evidence]="Issuer: {issuer}. Valid from {start} until {end} ({days} days left). Names: {names}."

  [tls.cert.soon.title]="The certificate expires soon"
  [tls.cert.soon.meaning]="The certificate matches the site and is trusted, and it expires within 14 days. After that date, browsers show a warning and many visitors will leave."
  [tls.cert.soon.fix]="Ask the host to renew the certificate now. If renewal is automatic, ask them to confirm the next certificate is already lined up."
  [tls.cert.soon.evidence]="Issuer: {issuer}. Valid until {end} ({days} days left). Names: {names}."

  [tls.cert.expired.title]="The certificate is expired or not valid yet"
  [tls.cert.expired.meaning]="Browsers will warn visitors, and many will not continue to the site."
  [tls.cert.expired.fix]="Ask the host to install a current certificate for this exact site name."
  [tls.cert.expired.evidence]="Issuer: {issuer}. Valid from {start} until {end} ({days} days left). Names: {names}."

  [tls.cert.mismatch.title]="The certificate name does not match the site"
  [tls.cert.mismatch.meaning]="The certificate is for a different name than the one that was checked. Browsers show a warning that the connection may not be the real site."
  [tls.cert.mismatch.fix]="Ask the host to install a certificate that lists {domain}."
  [tls.cert.mismatch.evidence]="Issuer: {issuer}. Valid until {end}. Names on the certificate: {names}."

  [tls.cert.untrusted.title]="This computer did not trust the certificate"
  [tls.cert.untrusted.meaning]="The certificate chain failed the normal trust check. Visitors can see a browser warning even when the dates and the name look fine."
  [tls.cert.untrusted.fix]="Ask the host to install a certificate from a public certificate authority, including any intermediate certificates the authority provides."
  [tls.cert.untrusted.evidence]="Issuer: {issuer}. Valid until {end}. Names: {names}. Checker note: {detail}."

  [tls.cert.unread.title]="The certificate could not be read"
  [tls.cert.unread.meaning]="The check could not complete a TLS handshake on port 443, so expiry and issuer were not judged."
  [tls.cert.unread.fix]="Confirm the site answers on https from a normal browser. Then run this check again."
  [tls.cert.unread.evidence]="{detail}"

  [tls.protocols.ok.title]="Old TLS versions are turned off"
  [tls.protocols.ok.meaning]="TLS 1.0 and TLS 1.1 are obsolete and browsers have dropped them. This site refused those versions and accepted a current one."
  [tls.protocols.ok.evidence]="Supported: {supported}. Refused: {refused}."

  [tls.protocols.old.title]="The site still accepts an obsolete TLS version"
  [tls.protocols.old.meaning]="TLS 1.0 and TLS 1.1 have known weaknesses and are turned off in current browsers. A site that still accepts them can be reached by old clients in a weaker way."
  [tls.protocols.old.fix]="Ask the host to allow only TLS 1.2 and TLS 1.3."
  [tls.protocols.old.evidence]="Accepted old versions: {old}. Also supported: {supported}. Could not test from this computer: {untested}."

  [tls.protocols.weakstack.title]="The site did not accept TLS 1.2 or TLS 1.3"
  [tls.protocols.weakstack.meaning]="Current browsers need TLS 1.2 or TLS 1.3. This check could not open either one."
  [tls.protocols.weakstack.fix]="Ask the host to enable TLS 1.2 and TLS 1.3 and to turn off TLS 1.0 and TLS 1.1."
  [tls.protocols.weakstack.evidence]="Supported: {supported}. Refused: {refused}. Could not test: {untested}."

  [tls.protocols.unread.title]="TLS versions could not be fully tested"
  [tls.protocols.unread.meaning]="This computer's TLS tool could not complete the version check, so the report does not claim that old versions are off."
  [tls.protocols.unread.fix]="Run the check again from a computer with a current OpenSSL."
  [tls.protocols.unread.evidence]="{detail}"

  [dns.spf.ok.title]="SPF tells other mail servers who may send your mail"
  [dns.spf.ok.meaning]="SPF is a DNS record that lists which servers may send email for this domain. The record ends with a clear rule."
  [dns.spf.ok.evidence]="SPF record: {record}"

  [dns.spf.plusall.title]="SPF allows anyone to send mail as this domain"
  [dns.spf.plusall.meaning]="The SPF record ends with +all. That tells other mail providers to accept mail from any server. Anyone can then send mail that looks like it came from this domain."
  [dns.spf.plusall.fix]="Ask the email host to replace +all with a list of their sending servers and -all. If this domain does not send mail, the record can be v=spf1 -all."
  [dns.spf.plusall.evidence]="SPF record: {record}"

  [dns.spf.neutral.title]="SPF does not say what to do with other senders"
  [dns.spf.neutral.meaning]="The SPF record ends with ?all, which is a neutral result. Receiving mail servers are left to guess."
  [dns.spf.neutral.fix]="Ask the email host to end the record with -all after the real sending servers are listed."
  [dns.spf.neutral.evidence]="SPF record: {record}"

  [dns.spf.weak.title]="SPF has no final all rule"
  [dns.spf.weak.meaning]="The SPF record does not end in -all, ~all, or ?all, and it does not redirect to another record. Receivers may treat mail from unknown servers inconsistently."
  [dns.spf.weak.fix]="Ask the email host to finish the record with -all once the real sending servers are listed."
  [dns.spf.weak.evidence]="SPF record: {record}"

  [dns.spf.redirect.title]="SPF redirects to another domain"
  [dns.spf.redirect.meaning]="The SPF record uses redirect=, so the real rules live on another domain. This check reads only this domain's record."
  [dns.spf.redirect.evidence]="SPF record: {record}"

  [dns.spf.missing.title]="No SPF record is published"
  [dns.spf.missing.meaning]="Other mail providers have no SPF instruction for this domain. Mail that pretends to come from this domain is easier to send."
  [dns.spf.missing.fix]="If the domain sends mail, ask the email host for the SPF record they want. If the domain does not send mail, publish v=spf1 -all."
  [dns.spf.missing.evidence]="No TXT record starting with v=spf1 was found at {domain}. Mail hosts seen: {mx}."

  [dns.dmarc.ok.title]="DMARC tells receivers to reject fake mail"
  [dns.dmarc.ok.meaning]="DMARC builds on SPF and DKIM. A policy of quarantine or reject tells other providers what to do with mail that fails those checks."
  [dns.dmarc.ok.evidence]="DMARC record: {record}"

  [dns.dmarc.none.title]="DMARC is in monitor-only mode"
  [dns.dmarc.none.meaning]="A DMARC record exists and its policy is p=none. Receivers can send you reports, and they are not asked to quarantine or reject failed mail."
  [dns.dmarc.none.fix]="After you have read the reports and real mail passes, ask the email host to move the policy to quarantine and then to reject."
  [dns.dmarc.none.evidence]="DMARC record: {record}"

  [dns.dmarc.missing.title]="No DMARC record is published"
  [dns.dmarc.missing.meaning]="There is no _dmarc DNS record. Receivers are not given a policy for mail that claims to be from this domain."
  [dns.dmarc.missing.fix]="Ask the email host to publish a DMARC record. A domain that does not send mail can use v=DMARC1; p=reject; sp=reject."
  [dns.dmarc.missing.evidence]="No DMARC TXT record was found at _dmarc.{domain}."

  [dns.dmarc.malformed.title]="The DMARC record is missing a policy"
  [dns.dmarc.malformed.meaning]="A TXT record at _dmarc exists and it does not include a p= policy, so receivers may ignore it."
  [dns.dmarc.malformed.fix]="Ask the email host to publish a record that includes p=none, p=quarantine, or p=reject."
  [dns.dmarc.malformed.evidence]="DMARC record: {record}"

  [dns.dkim.found.title]="A DKIM key is published"
  [dns.dkim.found.meaning]="DKIM lets receiving mail servers check that mail from this domain was signed by a key you published. A usable key was found at a common selector name."
  [dns.dkim.found.evidence]="Selector {selectors} published a DKIM key. This check looked at: {tried}."

  [dns.dkim.wildcard.title]="DKIM selector names are published with an empty key"
  [dns.dkim.wildcard.meaning]="An empty DKIM key (p= with nothing after it) means that selector is turned off. A made-up selector name answered the same way as the usual names, which means a wildcard record covers every selector. That pairs with a domain that does not send its own mail. It is not a working mail signature."
  [dns.dkim.wildcard.fix]="No action needed while this domain does not send email. When you start sending from this domain, the email host must publish a real DKIM key for their selector."
  [dns.dkim.wildcard.evidence]="Made-up name {canary} and the usual names ({selectors}) answered with: {record}"

  [dns.dkim.none.title]="No DKIM key was found at the usual selector names"
  [dns.dkim.none.meaning]="DKIM selectors are chosen by the email host, so a short list cannot prove that DKIM is absent. None of the usual names published a usable key."
  [dns.dkim.none.fix]="If you send email from this domain, ask the email host which selector they use and confirm it is published. If you do not send email, no change is required."
  [dns.dkim.none.evidence]="No usable key at: {selectors}."

  [dns.caa.present.title]="CAA lists who may sell certificates for this domain"
  [dns.caa.present.meaning]="A CAA record tells certificate authorities whether they are allowed to issue certificates for the domain. This is an extra limit. It does not replace the certificate itself."
  [dns.caa.present.evidence]="CAA: {record}"

  [dns.caa.missing.title]="No CAA record is published"
  [dns.caa.missing.meaning]="CAA is optional. Without it, any public certificate authority may issue a certificate for the domain if they complete their own checks."
  [dns.caa.missing.fix]="Optional: ask the DNS host to add a CAA record naming the company that already issues your certificate."
  [dns.caa.missing.evidence]="No CAA record was found at {domain}."

  [dns.dnssec.ok.title]="DNSSEC is set up for the domain"
  [dns.dnssec.ok.meaning]="A DS record is published at the parent zone. That record is how resolvers know the domain's DNS answers can be checked for tampering."
  [dns.dnssec.ok.evidence]="DS: {record}"

  [dns.dnssec.missing.title]="No DNSSEC DS record was seen"
  [dns.dnssec.missing.meaning]="DNSSEC lets resolvers detect tampered DNS answers. Many small sites run without it. Turning it on is a DNS-host setting."
  [dns.dnssec.missing.fix]="Optional: ask the DNS host to enable DNSSEC and to publish the DS record at the registrar."
  [dns.dnssec.missing.evidence]="No DS record was returned for {domain}."

  [dns.mx.present.title]="The domain has mail servers"
  [dns.mx.present.meaning]="MX records say which servers receive email for the domain."
  [dns.mx.present.evidence]="MX: {record}"

  [dns.mx.null.title]="The domain is marked as not receiving email"
  [dns.mx.null.meaning]="A null MX record (a single dot) is the standard way to say this domain does not accept email. That is a sound setup when mail is handled on a different domain."
  [dns.mx.null.evidence]="MX: {record}"

  [dns.mx.none.title]="No MX record is published"
  [dns.mx.none.meaning]="The domain has no MX record, so other providers have no official server for its inbox."
  [dns.mx.none.fix]="If you want an inbox on this domain, ask the email host for the MX records. If you do not, a null MX and an SPF record of v=spf1 -all make that choice explicit."
  [dns.mx.none.evidence]="No MX record was found at {domain}."

  [dns.mail.conflict.title]="The homepage shows an email address that DNS says this domain cannot send"
  [dns.mail.conflict.meaning]="The homepage lists an address at this domain, while SPF or MX says the domain does not send or receive mail. Messages from that address may be rejected, and receivers have little reason to trust them."
  [dns.mail.conflict.fix]="Either send mail through a host that is listed in SPF and DKIM, or put a mailbox on the domain you actually send from."
  [dns.mail.conflict.evidence]="The homepage lists an email address at this domain. The address is not copied into this report. SPF: {spf}. MX: {mx}."

  [dns.lookup.failed.title]="DNS records could not be read"
  [dns.lookup.failed.meaning]="The DNS lookup tool failed, so SPF, DMARC, DKIM, CAA, DNSSEC, and MX were not judged."
  [dns.lookup.failed.fix]="Install dig (package dnsutils on Debian or Ubuntu) and run the check again from a network that can resolve public DNS."
  [dns.lookup.failed.evidence]="{detail}"

  [file.robots.ok.title]="robots.txt is present"
  [file.robots.ok.meaning]="robots.txt tells well-behaved search tools which addresses they may fetch. It is a public file. It is not a lock on those addresses."
  [file.robots.ok.evidence]="Status {status}. First lines: {snippet}"

  [file.robots.missing.title]="No robots.txt file was found"
  [file.robots.missing.meaning]="Search tools then use their own defaults. Many small sites run this way."
  [file.robots.missing.fix]="Optional: add a robots.txt if you want to point crawlers at your sitemap."
  [file.robots.missing.evidence]="GET /robots.txt returned status {status}."

  [file.robots.bad.title]="The robots.txt address returned a page that is not a robots file"
  [file.robots.bad.meaning]="The server answered, and the body does not look like a robots.txt file. It was treated as a normal page, not as crawler rules."
  [file.robots.bad.evidence]="Status {status}. The body did not contain a User-agent, Allow, Disallow, or Sitemap line."

  [file.sitemap.ok.title]="sitemap.xml is present"
  [file.sitemap.ok.meaning]="A sitemap lists addresses for search tools. This check opened the sitemap file itself and did not visit every address inside it."
  [file.sitemap.ok.evidence]="Status {status}. Addresses listed: {count}."

  [file.sitemap.missing.title]="No sitemap.xml file was found"
  [file.sitemap.missing.meaning]="Search tools can still index the site from links. A sitemap is optional."
  [file.sitemap.missing.fix]="Optional: ask the developer to publish a sitemap if the site has many pages."
  [file.sitemap.missing.evidence]="GET /sitemap.xml returned status {status}."

  [file.sitemap.bad.title]="The sitemap address returned a page that is not a sitemap"
  [file.sitemap.bad.meaning]="The body does not look like an XML sitemap. It was not treated as a list of site addresses."
  [file.sitemap.bad.evidence]="Status {status}."

  [file.security.ok.title]="A security contact file is published"
  [file.security.ok.meaning]="/.well-known/security.txt tells researchers how to reach you about a security problem, and it includes an expiry date that is still in the future."
  [file.security.ok.evidence]="Status {status}. Contact: {contact}. Expires: {expires}."

  [file.security.expired.title]="The security contact file is expired or has no expiry date"
  [file.security.expired.meaning]="A security.txt file is published. The standard asks for an Expires date so readers know the contact is current. The date is missing or already past."
  [file.security.expired.fix]="Update the Expires line to a date in the future, and confirm the Contact line still reaches you."
  [file.security.expired.evidence]="Status {status}. Contact: {contact}. Expires: {expires}."

  [file.security.missing.title]="No security contact file is published"
  [file.security.missing.meaning]="Researchers look at /.well-known/security.txt to find a person to email about a security problem. That file is not on this site. The site can be healthy without it. Publishing it makes contact straightforward."
  [file.security.missing.fix]="Add a text file at /.well-known/security.txt with a Contact line and an Expires date. The format is the public security.txt standard. Your host or developer can upload it."
  [file.security.missing.evidence]="GET /.well-known/security.txt returned status {status}."

  [file.sensitive.clean.title]="The usual sensitive file names were not publicly readable"
  [file.sensitive.clean.meaning]="This check requested a short, fixed list of file names that sometimes get left on a public site. Each response was compared with the real file format, so a generic 'page not found' page is not reported as a leak."
  [file.sensitive.clean.evidence]="{details}"

  [file.sensitive.exposed.title]="A sensitive file is publicly readable: {path}"
  [file.sensitive.exposed.meaning]="Anyone who requests this address receives the file. That can expose source code, passwords, or server details. The decision was based on the file's contents, not only on the status code."
  [file.sensitive.exposed.fix]="Remove the file from the public site, or block that address at the host. If the file held a password or a key, change that secret after the file is gone."
  [file.sensitive.exposed.evidence]="{path} returned status {status}. {detail}"

  [cms.found.title]="The homepage names a site builder"
  [cms.found.meaning]="The homepage HTML or headers contain a hint of the product used to build the site. A version number, when it is printed in the page, is included. This is a hint from public text, not a login check."
  [cms.found.evidence]="{detail}"

  [cms.none.title]="No common site builder was named on the homepage"
  [cms.none.meaning]="The homepage did not show the usual marks of WordPress, Drupal, Joomla, Shopify, Wix, Squarespace, Webflow, Ghost, Next.js, Hugo, or similar. Many custom and static sites look like this."
  [cms.none.evidence]="No generator tag or known asset path was found in the homepage HTML or response headers."

  [mixed.none.title]="The homepage does not load page parts over plain http"
  [mixed.none.meaning]="On an encrypted page, images, scripts, or styles loaded from an http:// address are called mixed content. Browsers block the risky kinds. This check read the homepage HTML and did not run scripts."
  [mixed.none.evidence]="No script, style, frame, or image on the homepage pointed at an http:// address."

  [mixed.found.title]="The homepage loads some parts over plain http"
  [mixed.found.meaning]="The encrypted page still points at http:// addresses for page parts. Browsers block scripts and frames in that situation, and they may allow images. Either way, those addresses should be https."
  [mixed.found.fix]="Ask the developer to change each http:// address below to https://, or to a relative address on this site."
  [mixed.found.evidence]="{detail}"

  [mixed.skipped.title]="Mixed content was not judged"
  [mixed.skipped.meaning]="Mixed content is about an encrypted page loading plain http parts. The final homepage address was not https, so this part does not apply."
  [mixed.skipped.evidence]="Final homepage address: {url}"

  [cookie.none.title]="The homepage response did not set a cookie"
  [cookie.none.meaning]="No Set-Cookie header arrived with the homepage. A script can still store a cookie after the page loads. This check does not run scripts, so it only sees cookies the server sets on the response."
  [cookie.none.evidence]="No Set-Cookie header on the homepage response."

  [cookie.ok.title]="Cookies set by the homepage have the usual safety flags"
  [cookie.ok.meaning]="Each cookie from the homepage response includes Secure, HttpOnly, and SameSite. Secure keeps the cookie on https. HttpOnly keeps page scripts from reading it. SameSite limits when the browser sends it to other sites."
  [cookie.ok.evidence]="{detail}"

  [cookie.problem.title]="A cookie is missing a safety flag: {name}"
  [cookie.problem.meaning]="Cookies set by the homepage should say whether they are https-only, hidden from page scripts, and limited to this site. A missing flag is a gap in that cookie. The cookie's value was not copied into this report."
  [cookie.problem.fix]="Ask the developer to add the missing flags. Secure and SameSite=Lax fit almost every cookie. HttpOnly fits cookies that page scripts do not need to read."
  [cookie.problem.evidence]="Cookie {name}. {detail}"

  [home.missing.title]="The homepage could not be loaded"
  [home.missing.meaning]="Header, cookie, mixed-content, and builder checks need the homepage response. That request did not succeed, so those parts were skipped."
  [home.missing.fix]="Open the site in a browser, confirm it loads, and run the check again."
  [home.missing.evidence]="{detail}"

  [home.left.title]="The homepage address moved to another website"
  [home.left.meaning]="The address we opened redirected to a different site. Header and page checks below describe that final page. File checks still used the original site name."
  [home.left.fix]="Ask the host whether that redirect is intentional."
  [home.left.evidence]="Final page host: {host}."
)
