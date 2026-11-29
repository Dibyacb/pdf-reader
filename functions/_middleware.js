function parseUserAgent(ua = '') {
  let deviceType = 'Desktop';
  if (/iPad|Tablet/i.test(ua)) deviceType = 'Tablet';
  else if (/Mobile|Android|iPhone|iPod/i.test(ua)) deviceType = 'Mobile';

  let os = 'Unknown';
  if (/Windows/i.test(ua)) os = 'Windows';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/iPhone|iPad|iPod/i.test(ua)) os = 'iOS';
  else if (/Mac OS X|Macintosh/i.test(ua)) os = 'macOS';
  else if (/Linux/i.test(ua)) os = 'Linux';

  let browser = 'Unknown';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/OPR\//i.test(ua) || /Opera/i.test(ua)) browser = 'Opera';
  else if (/Chrome\//i.test(ua) && !/Edg\//i.test(ua)) browser = 'Chrome';
  else if (/Safari\//i.test(ua) && !/Chrome\//i.test(ua)) browser = 'Safari';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';

  return { deviceType, os, browser };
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

  // Only track main HTML page navigations (skip static files and API calls)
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

      const ua = request.headers.get('user-agent') || '';
      const { deviceType, os, browser } = parseUserAgent(ua);
      const cf = request.cf || {};
      const ip = request.headers.get('cf-connecting-ip') || '';
      const referrer = request.headers.get('referer') || '';
      const source = referrer.includes('project-showcase-4kt.pages.dev') ? 'showcase' : 'direct';

      waitUntil(
        env.DB.prepare(
          `INSERT INTO project_clicks (
            project_id, project_title, source, action, ip,
            country, city, region, timezone, isp,
            device_type, device_model, os, browser, screen,
            referrer, user_agent, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            project ? project.id : null,
            project ? project.title : host,
            source,
            'visit',
            ip,
            cf.country || '',
            cf.city || '',
            cf.region || '',
            cf.timezone || '',
            cf.asOrganization || '',
            deviceType,
            '',
            os,
            browser,
            '',
            referrer,
            ua,
            new Date().toISOString()
          )
          .run()
          .catch((err) => console.error('D1 click log error:', err))
      );
    } catch (err) {
      console.error('Middleware error:', err);
    }
  }

  return next();
}
