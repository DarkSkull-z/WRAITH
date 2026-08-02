package fingerprint

// rules.go contains the embedded technology detection rule set. It's a small,
// hand-curated subset of Wappalyzer-style signals — enough to identify the
// common web stacks without shipping the full Wappalyzer JSON. Each rule is
// kept conservative to avoid false positives.

import "regexp"

// mustRe is a tiny helper so rule definitions stay readable.
func mustRe(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var rules = []Rule{
	// ---- Languages / runtimes ----
	{
		Name:    "PHP",
		Version: mustRe(`(?i)PHP/([\d.]+)`),
		Headers: map[string]*regexp.Regexp{"x-powered-by": mustRe(`(?i)php`)},
	},
	{
		Name:    "ASP.NET",
		Headers: map[string]*regexp.Regexp{"x-powered-by": mustRe(`(?i)asp\.net`), "x-aspnet-version": mustRe(`(?i).`)},
	},
	{
		Name:    "Express",
		Version: mustRe(`(?i)Express/([\d.]+)`),
		Headers: map[string]*regexp.Regexp{"x-powered-by": mustRe(`(?i)express`)},
	},
	{
		Name:    "Next.js",
		Headers: map[string]*regexp.Regexp{"x-powered-by": mustRe(`(?i)next\.?js`)},
		HTML:    []*regexp.Regexp{mustRe(`(?i)__NEXT_DATA__`)},
	},
	{
		Name:    "Nuxt",
		HTML:    []*regexp.Regexp{mustRe(`(?i)window\.__NUXT__`), mustRe(`(?i)id="__NUXT_DATA__"`)},
	},
	{
		Name:    "Django",
		Headers: map[string]*regexp.Regexp{"x-frame-options": mustRe(`(?i)deny`)},
		Cookies: map[string]*regexp.Regexp{"csrftoken": mustRe(`(?i).`)},
	},
	{
		Name:    "Laravel",
		Cookies: map[string]*regexp.Regexp{"laravel_session": mustRe(`(?i).`)},
		HTML:    []*regexp.Regexp{mustRe(`(?i)laravel_session`)},
	},
	{
		Name:    "Ruby on Rails",
		Cookies: map[string]*regexp.Regexp{"_rails_session": mustRe(`(?i).`)},
		Headers: map[string]*regexp.Regexp{"x-powered-by": mustRe(`(?i)phusion passenger`)},
	},
	{
		Name:    "Spring",
		Headers: map[string]*regexp.Regexp{"x-application-context": mustRe(`(?i).`)},
	},

	// ---- Web servers / proxies ----
	{
		Name:    "Nginx",
		Version: mustRe(`(?i)nginx/([\d.]+)`),
		Headers: map[string]*regexp.Regexp{"server": mustRe(`(?i)nginx`)},
	},
	{
		Name:    "Apache HTTPD",
		Version: mustRe(`(?i)apache/([\d.]+)`),
		Headers: map[string]*regexp.Regexp{"server": mustRe(`(?i)apache`)},
	},
	{
		Name:    "IIS",
		Version: mustRe(`(?i)microsoft-iis/([\d.]+)`),
		Headers: map[string]*regexp.Regexp{"server": mustRe(`(?i)microsoft-iis`)},
	},
	{
		Name:    "Cloudflare",
		Headers: map[string]*regexp.Regexp{"server": mustRe(`(?i)cloudflare`), "cf-ray": mustRe(`(?i).`)},
	},
	{
		Name:    "Akamai",
		Headers: map[string]*regexp.Regexp{"x-akamai-transformed": mustRe(`(?i).`)},
	},
	{
		Name:    "Envoy",
		Headers: map[string]*regexp.Regexp{"server": mustRe(`(?i)envoy`)},
	},
	{
		Name:    "Traefik",
		Headers: map[string]*regexp.Regexp{"server": mustRe(`(?i)traefik`)},
	},

	// ---- CMS / e-commerce ----
	{
		Name: "WordPress",
		HTML: []*regexp.Regexp{
			mustRe(`(?i)<meta name="generator" content="WordPress`),
			mustRe(`(?i)/wp-content/`),
			mustRe(`(?i)/wp-includes/`),
		},
	},
	{
		Name: "Drupal",
		HTML: []*regexp.Regexp{
			mustRe(`(?i)<meta name="Generator" content="Drupal`),
			mustRe(`(?i)Drupal\.settings`),
		},
	},
	{
		Name: "Joomla",
		HTML: []*regexp.Regexp{mustRe(`(?i)<meta name="generator" content="Joomla`)},
	},
	{
		Name: "Magento",
		HTML: []*regexp.Regexp{mustRe(`(?i)/skin/frontend/`), mustRe(`(?i)Mage\.Cookies`)},
	},
	{
		Name: "Shopify",
		HTML: []*regexp.Regexp{mustRe(`(?i)cdn\.shopify\.com`), mustRe(`(?i)x-shopify`)},
		Headers: map[string]*regexp.Regexp{"x-shopify-stage": mustRe(`(?i).`)},
	},

	// ---- JS frameworks / libs ----
	{
		Name: "React",
		HTML: []*regexp.Regexp{mustRe(`(?i)data-reactroot`), mustRe(`(?i)__REACT_DEVTOOLS_GLOBAL_HOOK__`)},
	},
	{
		Name: "Vue.js",
		HTML: []*regexp.Regexp{mustRe(`(?i)data-v-[0-9a-f]{8}`), mustRe(`(?i)vue\.runtime`)},
	},
	{
		Name: "Angular",
		HTML: []*regexp.Regexp{mustRe(`(?i)ng-version`), mustRe(`(?i)ng-app`)},
	},
	{
		Name: "jQuery",
		HTML: []*regexp.Regexp{mustRe(`(?i)jquery[.-]?v?(\d+\.\d+)`)},
	},
	{
		Name: "Bootstrap",
		HTML: []*regexp.Regexp{mustRe(`(?i)bootstrap(?:\.min)?\.css`)},
	},
	{
		Name: "Tailwind CSS",
		HTML: []*regexp.Regexp{mustRe(`(?i)tailwindcss`), mustRe(`(?i)class="[^"]*\b(flex|grid|mx-auto)\b`)},
	},
	{
		Name: "Bulma",
		HTML: []*regexp.Regexp{mustRe(`(?i)bulma(?:\.min)?\.css`)},
	},

	// ---- App servers / DBs (web UIs) ----
	{
		Name: "phpMyAdmin",
		HTML: []*regexp.Regexp{mustRe(`(?i)phpmyadmin`)},
	},
	{
		Name: "Adminer",
		HTML: []*regexp.Regexp{mustRe(`(?i)<span class="version">adminer`)},
	},
	{
		Name: "Kibana",
		HTML: []*regexp.Regexp{mustRe(`(?i)kbn-injected-metadata`)},
		Headers: map[string]*regexp.Regexp{"kbn-version": mustRe(`(?i).`)},
	},
	{
		Name: "Jenkins",
		Headers: map[string]*regexp.Regexp{"x-jenkins": mustRe(`(?i).`)},
		HTML:    []*regexp.Regexp{mustRe(`(?i)jenkins-instance-identity`)},
	},
	{
		Name: "Grafana",
		HTML: []*regexp.Regexp{mustRe(`(?i)window\.grafanaBootData`)},
	},
	{
		Name: "Prometheus",
		Headers: map[string]*regexp.Regexp{"x-prometheus-version": mustRe(`(?i).`)},
	},

	// ---- CDN / security headers hints ----
	{
		Name: "Varnish",
		Headers: map[string]*regexp.Regexp{"via": mustRe(`(?i)varnish`), "x-varnish": mustRe(`(?i).`)},
	},
}
