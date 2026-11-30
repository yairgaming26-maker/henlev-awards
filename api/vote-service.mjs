import {pbkdf2Sync} from 'node:crypto';
function passwordVerifier(key, salt) {
  const password = process.env[key];
  if (!password) throw new Error('Missing Vercel variable: ' + key);
  return pbkdf2Sync(password, salt, 100000, 32, 'sha256').toString('hex');
}
const staffSalt = 'bbc0310eb85ab24e0b134b4da6c1ff53875de047';
const resetSalt = '3402d9b94c3fd69e14865df5f84a48b17b083f64';
const staffVerifier = passwordVerifier('HENLEV_STAFF_PASSWORD', staffSalt);
const resetVerifier = passwordVerifier('HENLEV_RESET_PASSWORD', resetSalt);
const voteIds = [[0,1,2,3],[0,1,2,3],[0,1,2,3],[0,1,2,3],[0,1,2,3],[0,1,2,3],[0,1,2,3],[0,1,4,3],[0,1,2,3],[0,1,2,3],[0,1,2,3],[0,1,2,3],[0,1,2],[0,1,2,3],[0,1,2,3],[0,1,2,3],[0,1,2,3],[0,1,2,3],[0,1,2,3]];
const mediaItems = [[null,null,null,null],[null,null,null,null],[null,null,null,null],[null,null,null,null],[null,{"type":"kick","url":"https://kick.com/henlev/clips/clip_01M0SQ8J9K87BNV28V77BV2C1N"},null,{"type":"kick","url":"https://kick.com/henlev/clips/clip_01KWFQZKE8GN1DF8CN99XD3Z6S"}],[null,{"type":"kick","url":"https://kick.com/henlev/clips/clip_01KTXP00KKATYGYVQP5V3X3AJ3"},null,{"type":"kick","url":"https://kick.com/henlev/clips/clip_01KX5ZG7YFMF3R11Y5GEN2TZM6"}],[],[null,null,null,null],[null,null,null,null],[{"type":"kick","url":"https://kick.com/henlev/clips/clip_01M624E0G1HKYB2YYTHW6FNPXK"},null,null,null],[{"type":"kick","url":"https://kick.com/henlev/clips/clip_01M1W9DVG3XN9QDA88DG9KHH6S"},null,null,null],[null,null,null,null],[null,null,null],[null,{"type":"kick","url":"https://kick.com/henlev/clips/clip_01KTC1KM7A7PEH6Q0HSM2QZTRE"},{"type":"kick","url":"https://kick.com/henlev/clips/clip_01KTXP00KKATYGYVQP5V3X3AJ3"},null],[null,null,null,null],[{"type":"kick","url":"https://kick.com/henlev/clips/clip_01KTC1KM7A7PEH6Q0HSM2QZTRE"},null,null,null],[null,null,null,null],[null,null,null,null],[null,null,null,null]];
const schema = ["CREATE TABLE IF NOT EXISTS ballots(id TEXT PRIMARY KEY NOT NULL,choices TEXT NOT NULL,voter_key TEXT)","CREATE UNIQUE INDEX IF NOT EXISTS ballots_voter_key ON ballots(voter_key)","CREATE TABLE IF NOT EXISTS ballot_round(id INTEGER PRIMARY KEY CHECK(id=1),round INTEGER NOT NULL)","INSERT OR IGNORE INTO ballot_round VALUES(1,0)","CREATE TABLE IF NOT EXISTS ballot_secret(id INTEGER PRIMARY KEY CHECK(id=1),secret TEXT NOT NULL)","INSERT OR IGNORE INTO ballot_secret VALUES(1,hex(randomblob(32)))","CREATE TABLE IF NOT EXISTS staff_sessions(token_hash TEXT PRIMARY KEY NOT NULL,expires INTEGER NOT NULL)","CREATE TABLE IF NOT EXISTS staff_attempts(bucket TEXT PRIMARY KEY NOT NULL,attempts INTEGER NOT NULL,expires INTEGER NOT NULL)","CREATE TRIGGER IF NOT EXISTS clear_previous_ballots AFTER UPDATE OF round ON ballot_round WHEN NEW.round <> OLD.round BEGIN DELETE FROM ballots; END"];

const encoder = new TextEncoder();
const sessionLifetime = 6 * 60 * 60;

function json(value, status = 200, headers = {}) {
  return Response.json(value, {status, headers: {'Cache-Control': 'no-store', ...headers}});
}

function hex(bytes) {
  return Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');
}

async function digest(text) {
  return hex(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
}

async function passwordMatches(value, salt, verifier) {
  if (typeof value !== 'string' || value.length > 128 || !value) return false;
  const material = await crypto.subtle.importKey('raw', encoder.encode(value), 'PBKDF2', false, ['deriveBits']);
  const actual = hex(await crypto.subtle.deriveBits({name:'PBKDF2', hash:'SHA-256', iterations:100000,
    salt:encoder.encode(salt)}, material, 256));
  let difference = 0;
  for (let i = 0; i < actual.length; i++) difference |= actual.charCodeAt(i) ^ verifier.charCodeAt(i);
  return difference === 0;
}

async function requestData(request) {
  if (!request.headers.get('content-type')?.startsWith('application/json')) return null;
  const reader = request.body?.getReader();
  if (!reader) return null;
  const decoder = new TextDecoder();
  let size = 0, text = '';
  while (true) {
    const {done, value} = await reader.read();
    if (done) break;
    size += value.length;
    if (size > 4096) { await reader.cancel(); return null; }
    text += decoder.decode(value, {stream:true});
  }
  try { return JSON.parse(text + decoder.decode()); } catch { return null; }
}

async function withinAttemptLimit(db, now, scope, source) {
  const period = Math.floor(now / 300);
  const bucket = await digest(staffSalt + ':' + scope + ':' + period + ':' + source);
  await db.prepare('DELETE FROM staff_attempts WHERE expires <= ?').bind(now).run();
  const attempt = await db.prepare('INSERT INTO staff_attempts VALUES (?,1,?) ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1 RETURNING attempts')
    .bind(bucket, (period + 1) * 300).first();
  return attempt.attempts <= 12;
}

function canonicalAddress(source) {
  if (!source) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(source)) {
    const parts = source.split('.').map(Number);
    return parts.every(n => n <= 255) ? parts.join('.') : null;
  }
  if (!source.includes(':') || !/^[a-f\d:.]+$/i.test(source)) return null;
  try {
    const ip = new URL('http://[' + source + ']').hostname.slice(1,-1);
    if (ip === '::1') return '127.0.0.1';
    const mapped = /^::ffff:([a-f0-9]+):([a-f0-9]+)$/.exec(ip);
    if (!mapped) return ip;
    const hi = parseInt(mapped[1],16), lo = parseInt(mapped[2],16);
    return [hi >>> 8, hi & 255, lo >>> 8, lo & 255].join('.');
  } catch { return null; }
}

async function ballotRequest(request, db, voteIds, source) {
  const ip = canonicalAddress(source);
  if (!ip) return json({error:'address_unavailable'},503);
  const state = await db.prepare('SELECT round,secret FROM ballot_round JOIN ballot_secret USING(id) WHERE id=1').first();
  const key = await crypto.subtle.importKey('raw',encoder.encode(state.secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const voterKey = hex(await crypto.subtle.sign('HMAC',key,encoder.encode(state.round + ':' + ip)));
  const data = request.method === 'POST' ? await requestData(request) : null;
  const submit = new URL(request.url).pathname === '/api/ballots';
  const token = data?.token;
  if (request.method === 'POST' && (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token))) {
    return json({error:'invalid_ballot'},400);
  }
  const id = token ? await digest(token) : null;
  const picks = data?.choices;
  if (submit && (!Array.isArray(picks) || picks.length !== voteIds.length || picks.at(-1) === null
    || !picks.every((v,i) => v === null || voteIds[i].includes(v)))) return json({error:'invalid_ballot'},400);
  const requestedRound = data?.round ?? 0;
  if (!Number.isSafeInteger(requestedRound) || requestedRound < 0) return json({error:'invalid_round'},400);
  if (id && requestedRound === state.round) {
    // A returning legacy browser can associate its original ballot without changing any choice.
    await db.prepare(`UPDATE OR IGNORE ballots SET voter_key=? WHERE id=? AND voter_key IS NULL
      AND (SELECT round FROM ballot_round WHERE id=1)=?`).bind(voterKey,id,state.round).run();
  }
  const choices = submit ? JSON.stringify(picks) : null;
  if (submit && requestedRound === state.round) {
    const saved = await db.prepare(`INSERT INTO ballots(id,choices,voter_key)
      SELECT ?,?,? FROM ballot_round WHERE id=1 AND round=? ON CONFLICT DO NOTHING RETURNING id`)
      .bind(id,choices,voterKey,state.round).first();
    if (saved) return json({saved:true});
  }
  // Read the round and both uniqueness checks from one snapshot, including after a racing reset.
  const result = await db.prepare(`SELECT round,
    EXISTS(SELECT 1 FROM ballots WHERE voter_key=? OR id=?) AS voted,
    EXISTS(SELECT 1 FROM ballots WHERE id=? AND voter_key=? AND choices=?) AS retry
    FROM ballot_round WHERE id=1`).bind(voterKey,id,id,voterKey,choices).first();
  if (result.round !== state.round || (submit && requestedRound !== result.round)) {
    return json({error:'round_changed',round:result.round},409);
  }
  if (!submit) return json({round:result.round,voted:!!result.voted});
  if (result.retry) return json({saved:true});
  return json({error:'already_voted',round:result.round},409);
}

async function votingApi(request, db, voteIds, loginSource) {
  const url = new URL(request.url);
  const path = url.pathname;
  const now = Math.floor(Date.now() / 1000);
  const cookie = (token, age) => 'hl_staff=' + token + '; Path=/api/staff; HttpOnly; SameSite=Strict; Max-Age='
    + age + (url.protocol === 'https:' ? '; Secure' : '');
  if (request.method === 'POST' && request.headers.has('origin') && request.headers.get('origin') !== url.origin) {
    return json({error:'origin'}, 403);
  }
  if ((request.method === 'GET' && path === '/api/ballots/round')
    || (request.method === 'POST' && (path === '/api/ballots' || path === '/api/ballots/status'))) {
    return ballotRequest(request,db,voteIds,loginSource);
  }
  if (request.method === 'POST' && path === '/api/staff/login') {
    const data = await requestData(request);
    if (!data) return json({error:'invalid_login'}, 400);
    if (!await withinAttemptLimit(db, now, 'login', loginSource)) return json({error:'try_later'}, 429);
    if (!await passwordMatches(data.password, staffSalt, staffVerifier)) return json({error:'wrong_password'}, 401);
    const token = hex(crypto.getRandomValues(new Uint8Array(32)));
    await db.prepare('DELETE FROM staff_sessions WHERE expires <= ?').bind(now).run();
    await db.prepare('INSERT INTO staff_sessions VALUES (?,?)').bind(await digest(token), now + sessionLifetime).run();
    return json({ok:true}, 200, {'Set-Cookie':cookie(token, sessionLifetime)});
  }
  const token = /(?:^|;\s*)hl_staff=([a-f0-9]{64})(?:;|$)/.exec(request.headers.get('cookie') || '')?.[1];
  if (request.method === 'POST' && path === '/api/staff/logout') {
    if (token) await db.prepare('DELETE FROM staff_sessions WHERE token_hash=?').bind(await digest(token)).run();
    return json({ok:true}, 200, {'Set-Cookie':cookie('', 0)});
  }
  const reset = request.method === 'POST' && path === '/api/staff/reset';
  if (reset || (request.method === 'GET' && path === '/api/staff/results')) {
    if (!token || !await db.prepare('SELECT 1 FROM staff_sessions WHERE token_hash=? AND expires>?')
      .bind(await digest(token), now).first()) return json({error:'login_required'}, 401);
    if (reset) {
      const data = await requestData(request);
      if (!Number.isSafeInteger(data?.round) || data.round < 0) return json({error:'invalid_round'}, 400);
      if (!await withinAttemptLimit(db, now, 'reset', loginSource)) return json({error:'try_later'}, 429);
      if (!await passwordMatches(data.password, resetSalt, resetVerifier)) return json({error:'wrong_password'}, 403);
      // The trigger and the round change commit together. Replaying the request cannot clear new votes.
      const updated = await db.prepare('UPDATE ballot_round SET round=round+1 WHERE id=1 AND round=? RETURNING round')
        .bind(data.round).first();
      return updated ? json(updated) : json({error:'round_changed'}, 409);
    }
    const {results} = await db.prepare(`SELECT -1 AS category,(SELECT round FROM ballot_round WHERE id=1) AS nominee,COUNT(*) AS n FROM ballots
      UNION ALL SELECT j.key,j.value,COUNT(*) FROM ballots,json_each(ballots.choices) j
      WHERE j.type='integer' GROUP BY j.key,j.value`).all();
    const counts = voteIds.map(ids => ids.map(() => 0));
    let total = 0, round = 0;
    for (const row of results) {
      if (row.category === -1) { total = row.n; round = row.nominee; }
      else {
        const position = voteIds[row.category]?.indexOf(row.nominee) ?? -1;
        if (position >= 0) counts[row.category][position] = row.n;
      }
    }
    return json({total, counts, round});
  }
  return json({error:'not_found'}, 404);
}


// Kick's public clip metadata supplies the current video or playlist.
async function getKickClipSource(item, signal) {
  const url = new URL(item.url);
  const id = /^\/henlev\/clips\/(clip_[A-Z0-9]+)$/.exec(url.pathname)?.[1];
  if (item.type !== 'kick' || url.origin !== 'https://kick.com' || !id) throw new Error('Unknown clip');
  const response = await fetch('https://kick.com/api/v2/clips/' + id, { headers: { Accept: 'application/json' }, signal });
  if (!response.ok) throw new Error('Provider unavailable');
  const {clip} = await response.json();
  const sources = [clip?.playback_url, clip?.clip_url, clip?.video_url];
  const source = sources.find(value => typeof value === 'string' && /^https:\/\//.test(value));
  if (!source) throw new Error('Video unavailable');
  return source;
}

async function nomineeMediaResponse(request, mediaItems) {
  const { pathname } = new URL(request.url);
  const match = /^\/api\/nominee-media\/(\d+)\/(\d+)$/.exec(pathname);
  const item = match && mediaItems[match[1]]?.[match[2]];
  if (request.method !== 'GET' || !item) return new Response(null, {status:404});
  try {
    const src = await getKickClipSource(item, AbortSignal.timeout(8000));
    return Response.json({src}, {headers:{'Cache-Control':'public, max-age=300'}});
  } catch {
    return Response.json({error:'media_unavailable'}, {status:502, headers:{'Cache-Control':'no-store'}});
  }
}




let setup;
const sqlArg = value => value === null ? {type:'null'} : typeof value === 'number'
  ? {type:'integer',value:String(value)} : {type:'text',value:String(value)};

async function pipeline(statements) {
  const endpoint = new URL(process.env.TURSO_DATABASE_URL.replace(/^libsql:/,'https:'));
  if (endpoint.protocol !== 'https:') throw new Error('Invalid database URL');
  const response = await fetch(new URL('/v2/pipeline',endpoint),{
    method:'POST',signal:AbortSignal.timeout(10000),
    headers:{Authorization:'Bearer '+process.env.TURSO_AUTH_TOKEN,'Content-Type':'application/json'},
    body:JSON.stringify({requests:[...statements.map(([sql,args=[]])=>({
      type:'execute',stmt:{sql,args:args.map(sqlArg),want_rows:true}
    })),{type:'close'}]})
  });
  if (!response.ok) throw new Error('Database unavailable');
  const {results} = await response.json();
  if (!Array.isArray(results) || results.length !== statements.length + 1 ||
      results.some(r=>r.type !== 'ok')) throw new Error('Database query failed');
  return results[0].response.result;
}

const store = {prepare(sql) {
  function bind(...args) {
    async function rows() {
      const {cols,rows} = await pipeline([[sql,args]]);
      return rows.map(values=>Object.fromEntries(cols.map(({name},i)=>{
        const v=values[i];
        return [name,v.type==='null'?null:v.type==='integer'?Number(v.value):v.value];
      })));
    }
    return {run:()=>pipeline([[sql,args]]),first:async()=>(await rows())[0],
      all:async()=>({results:await rows()})};
  }
  return {...bind(),bind};
}};



export default {
  async fetch(request) {
    try {
      const url = new URL(request.url);
      if (url.pathname === '/api/vote-service') {
        url.pathname = '/api/' + (url.searchParams.get('__route') || '');
        request = new Request(url, request);
      }
      if (url.pathname.startsWith('/api/nominee-media/')) return await nomineeMediaResponse(request, mediaItems);
      setup ??= pipeline(schema.map(sql => [sql])).catch(error => {setup = undefined; throw error;});
      await setup;
      return await votingApi(request, store, voteIds, request.headers.get('x-vercel-forwarded-for'));
    } catch {
      return Response.json({error:'service_unavailable'}, {status:503, headers:{'Cache-Control':'no-store'}});
    }
  }
};
