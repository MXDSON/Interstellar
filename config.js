const basicAuthUser = process.env.BASIC_AUTH_USER || "";
const basicAuthPassword = process.env.BASIC_AUTH_PASSWORD || "";

const config = {
  // Authentication
  // Password protection stays off. Set BASIC_AUTH_USER and BASIC_AUTH_PASSWORD
  // before turning challenge on. There is no built-in username or password.
  challenge: false,
  users: basicAuthUser && basicAuthPassword ? { [basicAuthUser]: basicAuthPassword } : {},

  // Blocked Domains
  // Block access to specified domains and their subdomains.
  // Use hostnames only, without protocols or paths.
  blockedSites: ["googletagmanager.com", "amazon-adsystem.com", "doubleclick.net", "analytics.google.com"],

  // DNS Filtering
  // Configure DNS-based content filtering and privacy protection.
  filtering: {
    enabled: false,
    cloudflareFamilies: true, // Block malware and adult content.
    adblock: true,
    blockTrackers: true,
  },

  // Caching
  // When enabled, built images, scripts and styles are cached by the browser until a new build changes them
  cache: {
    enabled: true,
  },

  // Masqr
  // Restrict access to Interstellar using decoy pages and typed trigger phrases.
  masqr: {
    enabled: false,
    // Choose a built-in page. Per-cloak triggers override the shared trigger below.
    decoy: "/default/",
    trigger: process.env.MASQR_TRIGGER || null,
    searchTrigger: process.env.MASQR_SEARCH_TRIGGER || null,
    cloaks: {
      default: { trigger: null }, // null inherits masqr.trigger; set a string to override it.
      nginx: { trigger: null },
      "apache2-ubuntu": { trigger: null },
      "vercel-paused": { trigger: null },
      "vercel-404": { trigger: null },
      "firebase-hosting": { trigger: null },
      "cloudflare-workers": { trigger: null },
      "cloudflare-timeout": { trigger: null },
      "cloudflare-ratelimit": { trigger: null },
      netlify: { trigger: null },
    },
    secureCookie: true,
    sessionDays: 30,
    decoyOnly: false, // Only enable Masqr on hosts with configured decoys.

    // Named decoy folders can serve several domains. For example,
    // static/decoy/pinkmath/domains.json can contain
    // ["pinkmath.com", "pinkmath.org", "pinkmath.edu"].

    // Domain-Specific Triggers
    // A site's trigger overrides its cloak trigger. searchTrigger keeps the search-box unlock separate.
    sites: [],
  },
};

export default config;
