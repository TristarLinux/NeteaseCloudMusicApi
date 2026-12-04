'use strict';

const crypto = require('crypto');
const { WebSocketServer, WebSocket } = require('ws');

const ALLOWED_ACTIONS = new Set([
  'play',
  'pause',
  'toggle_play',
  'next',
  'prev',
  'seek',
  'set_volume',
  'load_track',
  'transfer_out'
]);

const ALLOWED_DEVICE_TYPES = new Set(['desktop', 'phone', 'tablet']);

function normalizePath(p) {
  if (!p || typeof p !== 'string') return '/ytm-connect';
  let trimmed = p.trim();
  if (!trimmed.startsWith('/')) trimmed = '/' + trimmed;
  if (trimmed.length > 1 && trimmed.endsWith('/')) {
    trimmed = trimmed.slice(0, -1);
  }
  return trimmed;
}

function getClientIp(req) {
  const fwd = req && req.headers && req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return (req && req.socket && req.socket.remoteAddress) || 'unknown';
}

function safeSend(ws, obj) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  try {
    ws.send(JSON.stringify(obj));
    return true;
  } catch (err) {
    return false;
  }
}

function clampString(val, maxLen) {
  if (typeof val !== 'string') return '';
  const trimmed = val.trim();
  return trimmed.length > maxLen ? trimmed.slice(0, maxLen) : trimmed;
}

function sanitizePlaybackState(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const numOrZero = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
  return {
    videoId: clampString(raw.videoId || '', 64),
    playlistId: clampString(raw.playlistId || '', 128),
    title: clampString(raw.title || '', 256),
    artist: clampString(raw.artist || '', 256),
    album: clampString(raw.album || '', 256),
    albumArtUrl: clampString(raw.albumArtUrl || '', 1024),
    positionSec: Math.max(0, numOrZero(raw.positionSec)),
    durationSec: Math.max(0, numOrZero(raw.durationSec)),
    isPlaying: Boolean(raw.isPlaying),
    volume: Math.max(0, Math.min(100, numOrZero(raw.volume))),
    updatedAtMs:
      typeof raw.updatedAtMs === 'number' && Number.isFinite(raw.updatedAtMs) && raw.updatedAtMs > 0
        ? Math.round(raw.updatedAtMs)
        : Date.now()
  };
}

function serializeRoomDevices(room) {
  const list = [];
  if (!room) return list;
  for (const entry of room.values()) {
    list.push({
      deviceId: entry.deviceId,
      deviceName: entry.deviceName,
      deviceType: entry.deviceType,
      state: entry.state,
      connectedAtMs: entry.connectedAtMs,
      lastSeenMs: entry.lastSeenMs
    });
  }
  return list;
}

/**
 * Create a lightweight HTTP handler serving the YTM Connect JSON health status.
 * Works directly with Node's `http.createServer` OR as Express route middleware:
 *   app.get('/ytm-connect/health', createHttpHandler(relay));
 */
function createHttpHandler(relay) {
  return function ytmConnectHealthHandler(req, res) {
    const stats = relay && typeof relay.getStats === 'function'
      ? relay.getStats()
      : { rooms: 0, devices: 0, pendingPairings: 0 };
    const body = JSON.stringify({
      ok: true,
      service: 'ytm-connect-relay',
      rooms: stats.rooms,
      devices: stats.devices,
      pendingPairings: stats.pendingPairings
    });
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*'
    });
    res.end(body);
  };
}

/**
 * Attach YTM Connect WebSocket relay to an existing Node `http.Server` (or Express server)
 * without interfering with existing HTTP routes or other WebSocket paths.
 *
 * @param {import('http').Server} httpServer
 * @param {object} [options]
 * @param {string} [options.path='/ytm-connect']
 * @param {number} [options.maxPayload=65536]
 * @param {number} [options.pairTtlMs=120000]
 * @param {number} [options.maxPendingPairings=1000]
 * @param {number} [options.pairRateLimitPerMin=20]
 * @param {number} [options.pingIntervalMs=30000]
 * @param {number} [options.deadTimeoutMs=75000]
 */
function attachYtmConnect(httpServer, options = {}) {
  const wsPath = normalizePath(options.path || '/ytm-connect');
  const maxPayload = Number(options.maxPayload) || 64 * 1024;
  const pairTtlMs = Number(options.pairTtlMs) || 120_000;
  const maxPendingPairings = Number(options.maxPendingPairings) || 1000;
  const pairRateLimitPerMin = Number(options.pairRateLimitPerMin) || 20;
  const pingIntervalMs = Number(options.pingIntervalMs) || 30_000;
  const deadTimeoutMs = Number(options.deadTimeoutMs) || 75_000;

  // In-memory state (zero DB, zero accounts, raw syncKey NEVER stored in rooms)
  /** @type {Map<string, Map<string, object>>} */
  const rooms = new Map();
  /** @type {Map<string, { syncKey: string, expiresAtMs: number }>} */
  const pendingPairings = new Map();
  /** @type {Map<string, { count: number, resetAtMs: number }>} */
  const rateLimits = new Map();

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload,
    perMessageDeflate: false
  });

  function purgeExpiredPairings(now) {
    for (const [code, record] of pendingPairings.entries()) {
      if (record.expiresAtMs <= now) {
        pendingPairings.delete(code);
      }
    }
  }

  function purgeExpiredRateLimits(now) {
    for (const [ip, bucket] of rateLimits.entries()) {
      if (bucket.resetAtMs <= now) {
        rateLimits.delete(ip);
      }
    }
  }

  function checkPairRateLimit(ip, now) {
    let bucket = rateLimits.get(ip);
    if (!bucket || bucket.resetAtMs <= now) {
      bucket = { count: 0, resetAtMs: now + 60_000 };
      rateLimits.set(ip, bucket);
    }
    bucket.count += 1;
    return bucket.count <= pairRateLimitPerMin;
  }

  function broadcastRoomDevices(roomId) {
    const room = rooms.get(roomId);
    if (!room || room.size === 0) return;
    const payload = {
      type: 'devices',
      devices: serializeRoomDevices(room)
    };
    const encoded = JSON.stringify(payload);
    for (const entry of room.values()) {
      if (entry.ws && entry.ws.readyState === WebSocket.OPEN) {
        try {
          entry.ws.send(encoded);
        } catch (err) {}
      }
    }
  }

  function broadcastDeviceState(roomId, senderDeviceId, state) {
    const room = rooms.get(roomId);
    if (!room) return;
    const encoded = JSON.stringify({
      type: 'device_state',
      deviceId: senderDeviceId,
      state
    });
    for (const entry of room.values()) {
      if (entry.deviceId === senderDeviceId) continue;
      if (entry.ws && entry.ws.readyState === WebSocket.OPEN) {
        try {
          entry.ws.send(encoded);
        } catch (err) {}
      }
    }
  }

  function detachFromRoom(ws) {
    const meta = ws._ytmMeta;
    if (!meta) return;
    ws._ytmMeta = null;

    const { roomId, deviceId } = meta;
    const room = rooms.get(roomId);
    if (!room) return;

    const current = room.get(deviceId);
    // Only remove if this exact socket is still the active entry for deviceId
    if (current && current.ws === ws) {
      room.delete(deviceId);
      if (room.size === 0) {
        rooms.delete(roomId);
      } else {
        broadcastRoomDevices(roomId);
      }
    }
  }

  function generateUniquePairCode(now) {
    purgeExpiredPairings(now);
    if (pendingPairings.size >= maxPendingPairings) {
      return null;
    }
    for (let attempt = 0; attempt < 25; attempt++) {
      const code = String(crypto.randomInt(100000, 1000000));
      if (!pendingPairings.has(code)) {
        return code;
      }
    }
    return null;
  }

  function handleMessage(ws, rawData) {
    const now = Date.now();
    ws._lastActivityMs = now;

    let msg;
    try {
      const text = typeof rawData === 'string' ? rawData : rawData.toString('utf8');
      msg = JSON.parse(text);
    } catch (err) {
      safeSend(ws, { type: 'error', message: 'Invalid JSON payload' });
      return;
    }

    if (!msg || typeof msg !== 'object' || typeof msg.type !== 'string') {
      safeSend(ws, { type: 'error', message: 'Missing message type' });
      return;
    }

    switch (msg.type) {
      case 'pair_create': {
        if (!checkPairRateLimit(ws._clientIp, now)) {
          safeSend(ws, { type: 'pair_error', message: 'Too many pairing requests; try again shortly' });
          return;
        }
        const syncKey = typeof msg.syncKey === 'string' ? msg.syncKey.trim() : '';
        if (syncKey.length < 16 || syncKey.length > 128) {
          safeSend(ws, { type: 'pair_error', message: 'Invalid syncKey length (must be 16..128 chars)' });
          return;
        }
        const code = generateUniquePairCode(now);
        if (!code) {
          safeSend(ws, { type: 'pair_error', message: 'Pairing relay busy; please retry' });
          return;
        }
        pendingPairings.set(code, { syncKey, expiresAtMs: now + pairTtlMs });
        safeSend(ws, {
          type: 'pair_code',
          code,
          expiresInSec: Math.max(1, Math.round(pairTtlMs / 1000))
        });
        return;
      }

      case 'pair_claim': {
        if (!checkPairRateLimit(ws._clientIp, now)) {
          safeSend(ws, { type: 'pair_error', message: 'Too many pairing attempts; try again shortly' });
          return;
        }
        const code = String(msg.code == null ? '' : msg.code).trim();
        if (!/^\d{6}$/.test(code)) {
          safeSend(ws, { type: 'pair_error', message: 'Invalid or expired pairing code' });
          return;
        }
        const record = pendingPairings.get(code);
        if (!record) {
          safeSend(ws, { type: 'pair_error', message: 'Invalid or expired pairing code' });
          return;
        }
        // Single-use: immediately delete whether expired or valid
        pendingPairings.delete(code);
        if (record.expiresAtMs <= now) {
          safeSend(ws, { type: 'pair_error', message: 'Invalid or expired pairing code' });
          return;
        }
        safeSend(ws, { type: 'pair_claimed', syncKey: record.syncKey });
        return;
      }

      case 'auth': {
        const roomId = typeof msg.roomId === 'string' ? msg.roomId.trim() : '';
        const deviceId = typeof msg.deviceId === 'string' ? msg.deviceId.trim() : '';
        if (roomId.length < 16 || roomId.length > 128 || !/^[a-zA-Z0-9_-]+$/.test(roomId)) {
          safeSend(ws, { type: 'auth_error', message: 'Invalid roomId' });
          return;
        }
        if (deviceId.length < 1 || deviceId.length > 64) {
          safeSend(ws, { type: 'auth_error', message: 'Invalid deviceId' });
          return;
        }

        const deviceName = clampString(msg.deviceName || '', 64) || 'Unknown Device';
        const rawType = typeof msg.deviceType === 'string' ? msg.deviceType.trim().toLowerCase() : 'desktop';
        const deviceType = ALLOWED_DEVICE_TYPES.has(rawType) ? rawType : 'desktop';

        // Clean up any previous room registration on this socket
        if (ws._ytmMeta) {
          detachFromRoom(ws);
        }

        let room = rooms.get(roomId);
        if (!room) {
          room = new Map();
          rooms.set(roomId, room);
        }

        // Replace stale socket if same deviceId reconnects
        const existing = room.get(deviceId);
        if (existing && existing.ws && existing.ws !== ws) {
          existing.ws._ytmMeta = null;
          try {
            existing.ws.close(4000, 'Replaced by new connection');
          } catch (err) {}
        }

        const entry = {
          ws,
          deviceId,
          deviceName,
          deviceType,
          state: null,
          connectedAtMs: now,
          lastSeenMs: now
        };
        room.set(deviceId, entry);
        ws._ytmMeta = { roomId, deviceId };

        const devices = serializeRoomDevices(room);
        safeSend(ws, { type: 'authed', deviceId, devices });
        broadcastRoomDevices(roomId);
        return;
      }

      case 'state': {
        const meta = ws._ytmMeta;
        if (!meta) {
          safeSend(ws, { type: 'error', message: 'Not authenticated' });
          return;
        }
        const room = rooms.get(meta.roomId);
        const entry = room && room.get(meta.deviceId);
        if (!entry || entry.ws !== ws) return;

        const cleanState = sanitizePlaybackState(msg.state);
        if (!cleanState) {
          safeSend(ws, { type: 'error', message: 'Invalid playback state' });
          return;
        }
        entry.state = cleanState;
        entry.lastSeenMs = now;
        broadcastDeviceState(meta.roomId, meta.deviceId, cleanState);
        return;
      }

      case 'command': {
        const meta = ws._ytmMeta;
        if (!meta) {
          safeSend(ws, { type: 'error', message: 'Not authenticated' });
          return;
        }
        const targetDeviceId = typeof msg.targetDeviceId === 'string' ? msg.targetDeviceId.trim() : '';
        const action = typeof msg.action === 'string' ? msg.action.trim() : '';
        if (!targetDeviceId || !ALLOWED_ACTIONS.has(action)) {
          safeSend(ws, {
            type: 'command_error',
            targetDeviceId,
            message: 'Invalid command target or action'
          });
          return;
        }

        // Strict room isolation: look up target ONLY inside sender's room
        const room = rooms.get(meta.roomId);
        const senderEntry = room && room.get(meta.deviceId);
        if (senderEntry) senderEntry.lastSeenMs = now;

        const targetEntry = room && room.get(targetDeviceId);
        if (!targetEntry || !targetEntry.ws || targetEntry.ws.readyState !== WebSocket.OPEN) {
          safeSend(ws, {
            type: 'command_error',
            targetDeviceId,
            message: 'Device offline'
          });
          return;
        }

        const payload =
          msg.payload && typeof msg.payload === 'object' && !Array.isArray(msg.payload)
            ? msg.payload
            : {};

        safeSend(targetEntry.ws, {
          type: 'command',
          fromDeviceId: meta.deviceId,
          action,
          payload
        });
        return;
      }

      case 'rename': {
        const meta = ws._ytmMeta;
        if (!meta) {
          safeSend(ws, { type: 'error', message: 'Not authenticated' });
          return;
        }
        const newName = clampString(msg.deviceName || '', 64);
        if (!newName) return;

        const room = rooms.get(meta.roomId);
        const entry = room && room.get(meta.deviceId);
        if (!entry || entry.ws !== ws) return;

        entry.deviceName = newName;
        entry.lastSeenMs = now;
        broadcastRoomDevices(meta.roomId);
        return;
      }

      case 'ping': {
        safeSend(ws, { type: 'pong', ts: now });
        return;
      }

      default: {
        safeSend(ws, { type: 'error', message: `Unknown message type: ${msg.type}` });
      }
    }
  }

  wss.on('connection', (ws, req) => {
    ws._clientIp = getClientIp(req);
    ws._lastActivityMs = Date.now();
    ws._ytmMeta = null;

    ws.on('pong', () => {
      ws._lastActivityMs = Date.now();
    });

    ws.on('message', (data) => {
      handleMessage(ws, data);
    });

    ws.on('close', () => {
      detachFromRoom(ws);
    });

    ws.on('error', () => {
      detachFromRoom(ws);
    });
  });

  // Only intercept HTTP Upgrade requests targeting wsPath (leaves Express/other WS intact)
  function onUpgrade(req, socket, head) {
    let pathname = '';
    try {
      pathname = normalizePath(new URL(req.url || '/', 'http://localhost').pathname);
    } catch (err) {
      return;
    }
    if (pathname !== wsPath) {
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit('connection', ws, req);
    });
  }

  if (httpServer && typeof httpServer.on === 'function') {
    httpServer.on('upgrade', onUpgrade);
  }

  // Heartbeat keepalive (30s ping, terminate dead sockets after 75s, purge expired state)
  const heartbeatTimer = setInterval(() => {
    const now = Date.now();
    purgeExpiredPairings(now);
    purgeExpiredRateLimits(now);

    for (const ws of wss.clients) {
      if (now - (ws._lastActivityMs || 0) > deadTimeoutMs) {
        detachFromRoom(ws);
        try {
          ws.terminate();
        } catch (err) {}
      } else if (ws.readyState === WebSocket.OPEN) {
        try {
          ws.ping();
        } catch (err) {}
      }
    }
  }, pingIntervalMs);

  if (typeof heartbeatTimer.unref === 'function') {
    heartbeatTimer.unref();
  }

  function getStats() {
    purgeExpiredPairings(Date.now());
    let devices = 0;
    for (const room of rooms.values()) {
      devices += room.size;
    }
    return {
      rooms: rooms.size,
      devices,
      pendingPairings: pendingPairings.size
    };
  }

  function close() {
    clearInterval(heartbeatTimer);
    if (httpServer && typeof httpServer.off === 'function') {
      httpServer.off('upgrade', onUpgrade);
    } else if (httpServer && typeof httpServer.removeListener === 'function') {
      httpServer.removeListener('upgrade', onUpgrade);
    }
    for (const ws of wss.clients) {
      try {
        ws.terminate();
      } catch (err) {}
    }
    rooms.clear();
    pendingPairings.clear();
    rateLimits.clear();
    return new Promise((resolve) => wss.close(() => resolve()));
  }

  const relay = {
    wss,
    path: wsPath,
    getStats,
    close
  };
  relay.httpHandler = createHttpHandler(relay);

  return relay;
}

module.exports = {
  attachYtmConnect,
  createHttpHandler,
  ALLOWED_ACTIONS,
  ALLOWED_DEVICE_TYPES
};
