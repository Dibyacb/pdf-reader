// functions/_middleware.js
// Enforces project pause status and logs verified human visits to D1,
// filtering out bots, crawlers, cloud/data-center IPs, prefetches, and rapid refreshes.

const BOT_UA_RE =
  /bot|crawl|spider|slurp|curl|wget|python|httpx|aiohttp|go-http-client|axios|node-fetch|headless|puppeteer|playwright|selenium|phantomjs|lighthouse|pagespeed|gtmetrix|pingdom|uptimerobot|facebookexternalhit|facebot|twitterbot|telegrambot|discordbot|slackbot|linkedinbot|embedcheck/i;

const DATACENTER_ISPS = [
  'google llc',
  'google cloud',
  'amazon',
  'aws',
  'microsoft corporation',
  'azure',
  'hetzner',
  'digitalocean',
  'ovh',
  'linode',
  'akamai connected cloud',
  'vultr',
  'oracle corporation',
  'alibaba',
  'tencent',
  'contabo',
  'scaleway',
  'leaseweb',
  'fly.io',
  'render',
  'railway',
  'vercel',
  'netlify',
  'meta platforms',
  'facebook',
];

const DIRECT_DEDUPE_MS = 10 * 60 * 1000; // 10-minute deduplication window per IP

function cleanHeader(val, max = 160) {
  if (!val || typeof val !== 'string') return '';
  const trimmed = val.replace(/^"+|"+$/g, '').trim();
  return trimmed ? trimmed.slice(0, max) : '';
}

function isDataCenterIsp(isp) {
  if (!isp) return false;
  const lower = isp.toLowerCase();
  return DATACENTER_ISPS.some((provider) => lower.includes(provider));
}

function parseVisitor(request) {
  const h = request.headers;
  const cf = request.cf || {};

  const ip =
    cleanHeader(h.get('cf-connecting-ip'), 64) ||
    cleanHeader(h.get('x-forwarded-for')?.split(',')[0], 64) ||
    '';

  const ua = cleanHeader(h.get('user-agent'), 512);
  const chModel = cleanHeader(h.get('sec-ch-ua-model'), 80);
  const chBrands = cleanHeader(h.get('sec-ch-ua'), 200);
  const acceptLanguage = cleanHeader(h.get('accept-language'), 128);
  const purpose = `${h.get('sec-purpose') || ''} ${h.get('purpose') || ''}`.toLowerCase();
  const isp = cleanHeader(cf.asOrganization, 120);

  // Device type
  let deviceType = 'Desktop';
  if (/iPad|Tablet|PlayBook|Silk|(Android(?!.*Mobile))/i.test(ua)) {
    deviceType = 'Tablet';
  } else if (/Mobi|iPhone|iPod|Android.*Mobile|Windows Phone|BlackBerry/i.test(ua)) {
    deviceType = 'Mobile';
  }

  // Operating System
  let os = 'Unknown';
  const androidMatch = ua.match(/Android\s+([0-9.]+)/i);
  const iosMatch = ua.match(/(?:iPhone|CPU)\s+OS\s+([0-9_]+)/i);
  const macMatch = ua.match(/Mac OS X\s+([0-9_]+)/i);

  if (androidMatch) {
    os = `Android ${androidMatch[1]}`;
  } else if (iosMatch) {
    os = `iOS ${iosMatch[1].replace(/_/g, '.')}`;
  } else if (/Windows NT 10\.0/i.test(ua)) {
    os = 'Windows 10/11';
  } else if (/Windows NT 6\.3/i.test(ua)) {
    os = 'Windows 8.1';
  } else if (/Windows NT 6\.1/i.test(ua)) {
    os = 'Windows 7';
  } else if (macMatch) {
    os = `macOS ${macMatch[1].replace(/_/g, '.')}`;
  } else if (/CrOS/i.test(ua)) {
    os = 'ChromeOS';
  } else if (/Linux/i.test(ua)) {
    os = 'Linux';
  }

  // Device Model
  let deviceModel = '';
  if (chModel && chModel !== 'K') {
    deviceModel = chModel;
  } else if (/iPhone/i.test(ua)) {
    deviceModel = 'iPhone';
  } else if (/iPad/i.test(ua)) {
    deviceModel = 'iPad';
  } else if (androidMatch) {
    const modelMatch = ua.match(/Android\s+[0-9.]+;\s*([^;)]+?)(?:\s+Build\/|\))/i);
    const candidate = modelMatch ? modelMatch[1].trim() : '';
    if (candidate && candidate !== 'K' && !/^wv$/i.test(candidate)) {
      deviceModel = candidate.slice(0, 64);
    } else {
      deviceModel = deviceType === 'Tablet' ? 'Android Tablet' : 'Android Phone';
    }
  } else if (/Windows/i.test(ua)) {
    deviceModel = 'Windows PC';
  } else if (/Macintosh|Mac OS X/i.test(ua)) {
    deviceModel = 'Mac';
  } else if (/Linux/i.test(ua)) {
    deviceModel = 'Linux PC';
  }

  // Browser
  let browser = 'Unknown';
  if (/Instagram/i.test(ua)) {
    browser = 'Instagram In-App';
  } else if (/FBAN|FBAV/i.test(ua)) {
    browser = 'Facebook In-App';
  } else if (/WhatsApp/i.test(ua)) {
    browser = 'WhatsApp In-App';
  } else if (/EdgA?\/([0-9.]+)/i.test(ua)) {
    browser = `Edge ${ua.match(/EdgA?\/([0-9]+)/i)[1]}`;
  } else if (/OPR\/([0-9.]+)/i.test(ua)) {
    browser = `Opera ${ua.match(/OPR\/([0-9]+)/i)[1]}`;
  } else if (/SamsungBrowser\/([0-9.]+)/i.test(ua)) {
    browser = `Samsung Internet ${ua.match(/SamsungBrowser\/([0-9]+)/i)[1]}`;
  } else if (/CriOS\/([0-9.]+)/i.test(ua)) {
    browser = `Chrome iOS ${ua.match(/CriOS\/([0-9]+)/i)[1]}`;
  } else if (/FxiOS\/([0-9.]+)/i.test(ua)) {
    browser = `Firefox iOS ${ua.match(/FxiOS\/([0-9]+)/i)[1]}`;
  } else if (/Chrome\/([0-9.]+)/i.test(ua) && !/Chromium/i.test(ua)) {
    browser = `Chrome ${ua.match(/Chrome\/([0-9]+)/i)[1]}`;
  } else if (/Firefox\/([0-9.]+)/i.test(ua)) {
    browser = `Firefox ${ua.match(/Firefox\/([0-9]+)/i)[1]}`;
  } else if (/Version\/([0-9.]+).*Safari/i.test(ua)) {
    browser = `Safari ${ua.match(/Version\/([0-9.]+)/i)[1]}`;
  } else if (/Safari/i.test(ua)) {
    browser = 'Safari';
  }

  // Bot, Headless, Prefetch & Spoofed UA Checks
  const chromeMajorMatch = ua.match(/Chrome\/([0-9]+)/i);
  const chromeMajor = chromeMajorMatch ? Number(chromeMajorMatch[1]) : null;
  const isMac10157 = /Mac OS X 10_15_7/i.test(ua);

  const isSpoofedMacChrome =
    isMac10157 &&
    chromeMajor !== null &&
    (chromeMajor === 124 || chromeMajor >= 145);

  const isIncompleteChrome =
    browser === 'Chrome' ||
    (/\bChrome\b/i.test(ua) && !/CriOS|Chromium/i.test(ua) && chromeMajor === null);

  const isPrefetch = /prefetch|preview|prerender/.test(purpose);
  const isHeadlessBrand = /HeadlessChrome/i.test(chBrands);

  const isBot = Boolean(
    !ua ||
      !/Mozilla\/5\.0/i.test(ua) ||
      BOT_UA_RE.test(ua) ||
      !acceptLanguage ||
      isPrefetch ||
      isHeadlessBrand ||
      isDataCenterIsp(isp) ||
      isIncompleteChrome ||
      isSpoofedMacChrome
  );

  // Sanitize referrer
  let referrer = '';
  const rawRef = cleanHeader(h.get('referer'), 300);
  if (rawRef) {
    try {
      const u = new URL(rawRef);
      referrer = `${u.hostname}${u.pathname === '/' ? '' : u.pathname}`.slice(0, 200);
    } catch {
      referrer = rawRef.slice(0, 200);
    }
  }

  return {
    ip,
    ua,
    isp,
    country: cleanHeader(cf.country, 16),
    city: cleanHeader(cf.city, 80),
    region: cleanHeader(cf.region, 80),
    timezone: cleanHeader(cf.timezone, 64),
    deviceType,
    deviceModel,
    os,
    browser,
    referrer,
    isBot,
  };
}

function pausedPageHtml(title, message) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${title} - Temporarily Paused</title>
  <style>
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #09090b; color: #fafafa; font-family: system-ui, -apple-system, sans-serif; padding: 24px; text-align: center; }
    .card { max-width: 420px; background: #18181b; border: 1px solid #27272a; border-radius: 16px; padding: 32px 24px; }
    h1 { font-size: 1.25rem; margin: 0 0 10px; }
    p { color: #a1a1aa; font-size: 0.95rem; line-height: 1.5; margin: 0; }
  </style>
</head>
<body>
  <div class="card">
    <h1>${title}</h1>
    <p>${message || 'This project is temporarily unavailable. Please check back later.'}</p>
  </div>
</body>
</html>`;
}

export async function onRequest(context) {
  const { request, env, next, waitUntil } = context;

  // Only inspect main HTML page navigations (skip static files and API calls)
  const url = new URL(request.url);
  const accept = request.headers.get('accept') || '';
  const isAsset = /\.(js|css|png|jpg|jpeg|gif|svg|webp|ico|woff2?|ttf|json|map)$/i.test(url.pathname);

  if (request.method !== 'GET' || isAsset || !accept.includes('text/html')) {
    return next();
  }

  if (env.DB) {
    try {
      const host = url.hostname.replace(/^www\./, '');
      const project = await env.DB.prepare(
        'SELECT id, title, is_paused, pause_message FROM projects WHERE live_url LIKE ? LIMIT 1'
      )
        .bind(`%${host}%`)
        .first();

      // Enforce pause toggle from your showcase admin panel
      if (project && Number(project.is_paused) === 1) {
        return new Response(
          pausedPageHtml(project.title || host, project.pause_message),
          { status: 503, headers: { 'content-type': 'text/html; charset=UTF-8' } }
        );
      }

      const v = parseVisitor(request);

      // Skip logging bots, crawlers, prefetches, and cloud/data-center IPs
      if (!v.isBot) {
        const projectId = project ? project.id : null;
        const projectTitle = project ? project.title : host;
        const source = v.referrer.includes('project-showcase-4kt.pages.dev') ? 'showcase' : 'direct';
        const dedupeCutoff = new Date(Date.now() - DIRECT_DEDUPE_MS).toISOString();

        waitUntil(
          (async () => {
            try {
              // Prevent duplicate visit logs from the same IP within 10 minutes
              if (v.ip) {
                const recent = await env.DB.prepare(
                  `SELECT id FROM project_clicks
                   WHERE ip = ? AND source = ? AND action = 'visit' AND created_at >= ?
                     AND ((? IS NOT NULL AND project_id = ?) OR (? IS NULL AND project_title = ?))
                   LIMIT 1`
                )
                  .bind(v.ip, source, dedupeCutoff, projectId, projectId, projectId, projectTitle)
                  .first();

                if (recent) return;
              }

              await env.DB.prepare(
                `INSERT INTO project_clicks (
                  project_id, project_title, source, action, ip,
                  country, city, region, timezone, isp,
                  device_type, device_model, os, browser, screen,
                  referrer, user_agent, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
              )
                .bind(
                  projectId,
                  projectTitle,
                  source,
                  'visit',
                  v.ip,
                  v.country,
                  v.city,
                  v.region,
                  v.timezone,
                  v.isp,
                  v.deviceType,
                  v.deviceModel,
                  v.os,
                  v.browser,
                  '',
                  v.referrer,
                  v.ua,
                  new Date().toISOString()
                )
                .run();
            } catch (err) {
              console.error('D1 click log error:', err);
            }
          })()
        );
      }
    } catch (err) {
      console.error('Middleware error:', err);
    }
  }

  return next();
}
