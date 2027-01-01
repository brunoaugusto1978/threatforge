# Domains of an organization

An organization is one tenant, with any number of domains. In **Operations → Tenants**, enter its
name, the e-mail of the administrator and the domains. They appear from the first sign-in, in
**Brands**. Domains with the same name (`brand.com`, `brand.com.br`) form one brand; different names
become one brand each, because each name is searched on its own. A domain that already belongs to
another tenant is refused.

**Organization** shows the domains, counted like this:

| Registered | Domains counted |
| --- | --- |
| `brand.com` and `brand.com.br` | 2 |
| `brand.com`, `shop.brand.com` and `app.brand.com` | 1 |
| `brand.com` in two brands | 1 |
| `brand.com` in an archived brand | 0 |
| A look-alike domain found by ThreatForge (`brannd.com`) | 0 |

A subdomain is part of its domain. The registered domain is found with a copy of the
[Public Suffix List](https://publicsuffix.org), so `city.sp.gov.br` or `brand.vercel.app`, which
have an owner of their own, count as one domain each.

The `webhook-worker` downloads that list once a week from `publicsuffix.org`, and every service uses
the new one in up to 10 minutes. Nothing is sent. Without network, or if the file looks wrong, the
last good list stays in use. `THREATFORGE_PUBLIC_SUFFIX_UPDATES=false` turns it off.
