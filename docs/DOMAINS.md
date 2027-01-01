# Domains and billing of a customer

One customer is one tenant, with any number of domains. In ThreatForge Enterprise every customer
has every feature of the license. What changes is the number of domains monitored.

## Register a customer

In **Operations → Tenants**, enter the name, the e-mail of the administrator and the domains. They
appear in the tenant from the first sign-in, in **Brands**. Domains with the same name
(`brand.com`, `brand.com.br`) form one brand; different names become one brand each, because each
name is searched on its own.

With Enterprise you also set the **contracted domains** and may start the continuous monitoring.
A domain that already belongs to another tenant is refused, so the same customer is not registered
twice.

## What counts

| Registered by the customer | Domains counted |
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
last good list stays in use. `THREATFORGE_PUBLIC_SUFFIX_UPDATES=false` turns it off. A month that
is over never changes because of a new list.

## Contract

In **Tenants → Domains**: contracted domains, price of each one in a month, price of each extra one
(empty: the same price) and currency. Only a platform administrator changes it, with a valid
license, and every change is in the audit of the customer. Prices are optional.

Nothing is blocked above the contract. The customer sees in **Brands** and **Organization** how
many domains it contracted and how many are extra, without prices.

## Billing report

**Operations → Billing** shows one month, with every customer: contracted, used, extra, amounts,
total, and a CSV file for a spreadsheet.

- The use of a month is the **most domains at the same time** in it (UTC). The report keeps which
  domains they were.
- Total = contracted domains × price + extra domains × price of an extra one. The contracted number
  is charged also when the customer used less.
- The month in progress uses the current contract. When the month ends, its contract and prices
  stay as they were: a later change never alters it.
- Without a contract or a price, the use is shown and no amount is calculated.
- A customer suspended for the whole month is not in the report. Suspended during the month, it is
  there with the use measured until then. There is no proportional amount.

The `webhook-worker` measures several times a day and must be running: **Last measured** shows
when. A domain added and removed between two measurements may not be counted.

The report calculates what to charge. It does not issue invoices or receive payments.

## API

For platform administrators: `GET /billing?month=2027-01`, `GET /billing.csv?month=2027-01` (add
`decimal=comma` for 49,90) and `PUT /tenants/{id}/contract` with
`{"domains": 5, "price_cents": 4990, "extra_cents": 5990, "currency": "BRL"}`.
`POST /tenants` also accepts `domains`, `contracted_domains` and `monitor`.
