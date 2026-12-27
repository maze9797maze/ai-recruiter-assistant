const cloud = require('@cloudbase/node-sdk');
const crypto = require('crypto');
const zlib = require('zlib');

const app = cloud.init({ env: cloud.SYMBOL_CURRENT_ENV });

const ENV_ID = 'ai-recruit-d1guqh8a95b2dcbb9';
const BUCKET = '6169-ai-recruit-d1guqh8a95b2dcbb9-1477498882';
const SESSION_TTL = 30 * 24 * 3600 * 1000; // 30 天

function fileID(path) {
  return `cloud://${ENV_ID}.${BUCKET}/${path}`;
}

async function readJSON(path) {
  try {
    // urlType: 'COS_URL' 直连 COS，绕开云存储 CDN 缓存，否则覆盖后立即读会拿到旧内容
    const res = await app.downloadFile({ fileID: fileID(path), urlType: 'COS_URL' });
    const buf = res && res.fileContent;
    if (!buf) return null;
    return JSON.parse(Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf));
  } catch (e) {
    return null;
  }
}

async function writeJSON(path, obj) {
  const buf = Buffer.from(JSON.stringify(obj), 'utf8');
  // 云存储 uploadFile 不会覆盖已存在的同名对象：先写到唯一临时目录（保持同名 basename），
  // 再用 copyFile 的 overwrite 覆盖目标，规避「第一次写入后内容冻结」的问题
  const dir = path.slice(0, path.lastIndexOf('/') + 1);
  const base = path.slice(path.lastIndexOf('/') + 1);
  const tmp = `${dir}.tmp-${Date.now()}-${Math.random().toString(36).slice(2)}/${base}`;
  await app.uploadFile({ cloudPath: tmp, fileContent: buf });
  try {
    await app.copyFile({ fileList: [{ srcPath: tmp, dstPath: path, overwrite: true, removeOriginal: true }] });
  } catch (e) {
    await removeFile(tmp);
    throw e;
  }
}

async function removeFile(path) {
  try {
    await app.deleteFile({ fileList: [fileID(path)] });
  } catch (e) {
    // 不存在则忽略
  }
}

async function getSession(token) {
  if (!token) return null;
  const s = await readJSON(`acc/sessions/${token}.json`);
  if (!s || s.expiresAt < Date.now()) return null;
  return s;
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

// 按 id 合并两份数组：同 id 取 updatedAt 较新者，墓碑防删除复活
function mergeById(localArr, cloudArr, tombstoneMap) {
  const byId = {};
  (localArr || []).forEach(x => { if (x && x.id) byId[x.id] = x; });
  (cloudArr || []).forEach(c => {
    if (!c || !c.id) return;
    const local = byId[c.id];
    if (!local) {
      byId[c.id] = c;
    } else {
      const lv = local.updatedAt || local.createdAt || 0;
      const cv = c.updatedAt || c.createdAt || 0;
      if (cv > lv) byId[c.id] = c;
    }
  });
  // 墓碑过滤：deletedAt >= updatedAt 的项丢弃（对两端已存在的项同样生效，删除不复活）
  return Object.values(byId).filter(x => {
    const delAt = (tombstoneMap && tombstoneMap[x.id]) || 0;
    return !(delAt >= (x.updatedAt || x.createdAt || 0));
  });
}

function mergeTomb(a, b) {
  const out = {};
  const keys = {};
  Object.keys(a || {}).forEach(k => { keys[k] = 1; });
  Object.keys(b || {}).forEach(k => { keys[k] = 1; });
  Object.keys(keys).forEach(k => { out[k] = Math.max((a && a[k]) || 0, (b && b[k]) || 0); });
  return out;
}

function validUsername(u) {
  return typeof u === 'string' && /^[a-zA-Z0-9_-]{2,32}$/.test(u);
}

function validPassword(p) {
  return typeof p === 'string' && p.length >= 6 && p.length <= 64;
}

async function handle(action, input) {
  switch (action) {
    case 'register': {
      const { username, password } = input;
      if (!validUsername(username)) return { ok: false, err: '用户名需2-32位，仅限字母/数字/_/-' };
      if (!validPassword(password)) return { ok: false, err: '密码需6-64位' };
      if (await readJSON(`acc/users/${username}.json`)) return { ok: false, err: '用户名已存在' };
      const salt = crypto.randomBytes(16).toString('hex');
      const hash = hashPassword(password, salt);
      await writeJSON(`acc/users/${username}.json`, { salt, hash, createdAt: Date.now() });
      return { ok: true };
    }

    case 'login': {
      const { username, password } = input;
      const u = await readJSON(`acc/users/${username}.json`);
      if (!u) return { ok: false, err: '用户名或密码错误' };
      const a = Buffer.from(hashPassword(password, u.salt), 'hex');
      const b = Buffer.from(u.hash, 'hex');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return { ok: false, err: '用户名或密码错误' };
      }
      const token = crypto.randomBytes(32).toString('hex');
      await writeJSON(`acc/sessions/${token}.json`, { username, expiresAt: Date.now() + SESSION_TTL });
      return { ok: true, token, username };
    }

    case 'logout': {
      if (input.token) await removeFile(`acc/sessions/${input.token}.json`);
      return { ok: true };
    }

    case 'me': {
      const s = await getSession(input.token);
      if (!s) return { ok: false, err: '未登录' };
      return { ok: true, username: s.username };
    }

    case 'pull': {
      const s = await getSession(input.token);
      if (!s) return { ok: false, err: '未登录' };
      const d = await readJSON(`acc/userdata/${s.username}.json`);
      if (!d) return { ok: true, jobs: [], candidates: [], tombstones: {jobs:{},candidates:{}}, updatedAt: 0 };
      return { ok: true, jobs: d.jobs || [], candidates: d.candidates || [], tombstones: d.tombstones || {jobs:{},candidates:{}}, updatedAt: d.updatedAt || 0 };
    }

    case 'push': {
      const s = await getSession(input.token);
      if (!s) return { ok: false, err: '未登录' };
      const jobs = Array.isArray(input.jobs) ? input.jobs : [];
      const candidates = Array.isArray(input.candidates) ? input.candidates : [];
      const tombstones = (input.tombstones && typeof input.tombstones === 'object') ? input.tombstones : {jobs:{},candidates:{}};

      // 服务端合并：先读现有数据，按 id 取 updatedAt 较新者，避免整份覆盖导致两端互相覆盖
      const existing = await readJSON(`acc/userdata/${s.username}.json`);
      const curJobs = (existing && Array.isArray(existing.jobs)) ? existing.jobs : [];
      const curCands = (existing && Array.isArray(existing.candidates)) ? existing.candidates : [];
      const curTomb = (existing && existing.tombstones && typeof existing.tombstones === 'object') ? existing.tombstones : {jobs:{},candidates:{}};

      const mergedTombJobs = mergeTomb(curTomb.jobs, tombstones.jobs);
      const mergedTombCands = mergeTomb(curTomb.candidates, tombstones.candidates);
      const mergedJobs = mergeById(curJobs, jobs, mergedTombJobs);
      const mergedCands = mergeById(curCands, candidates, mergedTombCands);

      await writeJSON(`acc/userdata/${s.username}.json`, {
        jobs: mergedJobs,
        candidates: mergedCands,
        tombstones: { jobs: mergedTombJobs, candidates: mergedTombCands },
        updatedAt: input.updatedAt || Date.now()
      });
      return { ok: true };
    }

    default:
      return { ok: false, err: '未知操作' };
  }
}

function gunzipOrNull(buf) {
  try { return zlib.gunzipSync(buf); } catch (e) { return null; }
}

// 解析云接入 HTTP 请求体：普通 JSON 字符串（前端把大请求 gzip+base64 后放进 _z 字段）
function parseBody(event) {
  const body = event.body;
  if (body == null) return event;
  if (Buffer.isBuffer(body)) {
    try { return JSON.parse(body.toString('utf8')); } catch (e) { return {}; }
  }
  if (typeof body === 'string') {
    try { return JSON.parse(body); } catch (e) { return {}; }
  }
  return event;
}

// 若带 _z 字段，还原出真正的入参（base64 解码 + gunzip）
function unwrap(input) {
  if (input && typeof input._z === 'string') {
    try {
      const raw = zlib.gunzipSync(Buffer.from(input._z, 'base64')).toString('utf8');
      return JSON.parse(raw) || input;
    } catch (e) { return input; }
  }
  return input;
}

exports.main = async (event) => {
  event = event || {};
  // 云接入 HTTP：body 是 JSON 字符串；fn invoke：event 直接是入参对象
  const input = unwrap(parseBody(event));

  const result = await handle(input.action, input);

  // 云接入 HTTP 请求 → 返回标准 HTTP 响应（含 CORS）
  if (event.httpMethod) {
    const headers = {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    };
    if (event.httpMethod === 'OPTIONS') {
      return { statusCode: 204, headers, body: '' };
    }
    return { statusCode: 200, headers, body: JSON.stringify(result) };
  }

  return result;
};
