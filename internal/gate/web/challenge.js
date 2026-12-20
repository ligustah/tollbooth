// Solves a tollbooth challenge: finds a decimal nonce n such that
// sha256(seed + n) starts with d zero bits, posts it, then reloads. The same
// file runs as the Web Worker that does the hashing.
(function () {
  "use strict";

  var K = new Int32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  // searcher returns a test for whether sha256(seed + n) has d (1..30)
  // leading zero bits. seed + n must fit one 55-byte SHA-256 block.
  function searcher(seed, d) {
    var sl = seed.length, buf = new Uint8Array(64), w = new Int32Array(64), i;
    for (i = 0; i < sl; i++) buf[i] = seed.charCodeAt(i);
    return function (n) {
      var s = "" + n, len = sl + s.length, i, x, y;
      for (i = 0; i < s.length; i++) buf[sl + i] = s.charCodeAt(i);
      buf[len] = 0x80;
      for (i = len + 1; i < 62; i++) buf[i] = 0;
      buf[62] = (len * 8) >>> 8;
      buf[63] = (len * 8) & 0xff;
      for (i = 0; i < 16; i++) {
        w[i] = buf[4 * i] << 24 | buf[4 * i + 1] << 16 | buf[4 * i + 2] << 8 | buf[4 * i + 3];
      }
      for (i = 16; i < 64; i++) {
        x = w[i - 15];
        y = w[i - 2];
        w[i] = w[i - 16] + w[i - 7] +
          ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ (x >>> 3)) +
          ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ (y >>> 10)) | 0;
      }
      var a = 0x6a09e667, b = 0xbb67ae85 | 0, c = 0x3c6ef372, e = 0xa54ff53a | 0,
        f = 0x510e527f, g = 0x9b05688c | 0, h = 0x1f83d9ab, k = 0x5be0cd19, t1, t2;
      for (i = 0; i < 64; i++) {
        t1 = k + ((f >>> 6 | f << 26) ^ (f >>> 11 | f << 21) ^ (f >>> 25 | f << 7)) +
          ((f & g) ^ (~f & h)) + K[i] + w[i] | 0;
        t2 = ((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) +
          ((a & b) ^ (a & c) ^ (b & c)) | 0;
        k = h; h = g; g = f; f = e + t1 | 0; e = c; c = b; b = a; a = t1 + t2 | 0;
      }
      return ((a + 0x6a09e667 | 0) >>> (32 - d)) === 0;
    };
  }

  if (typeof document === "undefined") {
    self.onmessage = function (ev) {
      var m = ev.data, test = searcher(m.seed, m.d), n = m.start, count = 0;
      for (;;) {
        count++;
        if (test(n)) {
          self.postMessage({ nonce: n, count: count });
          return;
        }
        n += m.step;
        if (count === 16384) {
          self.postMessage({ count: count });
          count = 0;
        }
      }
    };
    return;
  }

  var script = document.currentScript;

  function run() {
    var el = document.getElementById("tollbooth");
    if (!el) return;
    var data = function (k) { return el.getAttribute("data-" + k) || ""; };
    var token = data("challenge"), parts = token.split(".");
    var d = +parts[1], seed = parts[2];
    var bar = el.querySelector(".tb-bar"), status = el.querySelector(".tb-status");
    var estimate = el.querySelector(".tb-estimate");
    var expected = Math.pow(2, d), hashes = 0, t0 = Date.now();
    var finished = false, fellBack = false, workers = [], estimated = false;

    function duration(s) {
      return s < 90 ? Math.max(1, Math.round(s)) + " s" : Math.round(s / 60) + " min";
    }

    // progress also shows the expected solve time once the hash rate is
    // known, if it is long enough to be worth mentioning.
    function progress() {
      if (bar) bar.style.width = (95 * (1 - Math.exp(-hashes / expected))).toFixed(1) + "%";
      var elapsed = (Date.now() - t0) / 1000;
      if (!estimated && estimate && elapsed > 1 && hashes > 0) {
        estimated = true;
        var total = expected / (hashes / elapsed);
        if (total > 3) estimate.textContent = data("estimate").replace("{t}", duration(total));
      }
    }

    function stopWorkers() {
      for (var i = 0; i < workers.length; i++) workers[i].terminate();
      workers = [];
    }

    function show(text, buttons) {
      if (status) status.textContent = text;
      for (var i = 0; i < buttons.length; i++) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "tb-button";
        btn.textContent = buttons[i][0];
        btn.onclick = buttons[i][1];
        el.appendChild(btn);
      }
    }

    function reload() { location.reload(); }

    // proceed reloads into the real page, which the browser keeps hidden
    // until its first bytes arrive, so say that the check is over.
    function proceed() {
      if (estimate) estimate.textContent = "";
      el.className += " tb-loading";
      show(data("loading"), []);
      reload();
    }

    function fail() {
      finished = true;
      stopWorkers();
      show(data("fail"), [[data("retry"), reload]]);
    }

    // mayReload guards against reload loops when the pass doesn't stick.
    function mayReload() {
      try {
        var s = JSON.parse(sessionStorage.getItem("tollbooth") || "{}"), now = Date.now();
        if (!s.t || now - s.t > 120000) s = { n: 0, t: now };
        s.n++;
        sessionStorage.setItem("tollbooth", JSON.stringify(s));
        return s.n <= 3;
      } catch (e) {
        return true;
      }
    }

    function request(method, url, body, done) {
      var x = new XMLHttpRequest();
      x.open(method, url);
      x.onload = function () { done(x.status, x.responseText); };
      x.onerror = function () { done(0, ""); };
      if (body) x.setRequestHeader("Content-Type", "application/x-www-form-urlencoded");
      x.send(body);
    }

    function verified() {
      request("GET", data("check"), null, function (code) {
        if (code !== 204) return fail();
        if (data("mode") === "resubmit") {
          return show(data("done"), [[data("resend"), reload], [data("back"), function () { history.back(); }]]);
        }
        if (mayReload()) proceed(); else fail();
      });
    }

    function found(nonce) {
      if (finished) return;
      finished = true;
      stopWorkers();
      if (bar) bar.style.width = "100%";
      var body = "t=" + encodeURIComponent(token) + "&n=" + nonce + "&ms=" + (Date.now() - t0);
      request("POST", data("verify"), body, function (code) {
        if (code === 204) return verified();
        if (code === 409 && mayReload()) return reload();
        fail();
      });
    }

    function fallback() {
      if (fellBack || finished) return;
      fellBack = true;
      stopWorkers();
      var test = searcher(seed, d), n = 0;
      (function chunk() {
        var end = Date.now() + 25;
        while (Date.now() < end) {
          for (var j = 0; j < 256; j++, n++) {
            if (test(n)) return found(n);
          }
          hashes += 256;
        }
        progress();
        setTimeout(chunk, 0);
      })();
    }

    var count = Math.max(1, Math.min(navigator.hardwareConcurrency || 2, 8));
    try {
      if (!script || !window.Worker) throw new Error("no workers");
      for (var i = 0; i < count; i++) {
        var w = new Worker(script.src);
        w.onmessage = function (ev) {
          hashes += ev.data.count;
          if (ev.data.nonce !== undefined) found(ev.data.nonce); else progress();
        };
        w.onerror = function () { if (hashes === 0) fallback(); };
        w.postMessage({ seed: seed, d: d, start: i, step: count });
        workers.push(w);
      }
    } catch (e) {
      fallback();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", run);
  } else {
    run();
  }
})();
