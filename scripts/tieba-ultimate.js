/**
 * 贴吧 · 至尊一体版 — Surge http-response 脚本（binary-body-mode）
 * 处理：/c/f/excellent/personalized?…（首页「推荐」信息流，protobuf）
 *
 * 不依赖任何 protobuf 描述文件：直接在 wire 层（protobuf 二进制）上做字段取舍。
 *   data.2  (threadList) — 丢弃广告帖：含 brandLotteryAd / ad_show_type 标记；
 *                          保留 贴吧 Lite 的规则（ala_info 字段 113 = 直播广告帖，
 *                          hideVideoPost 开启时丢弃 video_info 字段 79 = 视频帖）
 *   data.27 (feed list)  — 丢弃推广位（「三国志王道天下吧」品牌抽奖卡 brandLotteryAd）
 *   data.9  (bannerList) — 丢弃推荐页顶部 afd banner 广告
 *   data.17 (liveAnswer) — 直播 banner 广告，整条删除
 *
 * 输出：$done({body: Uint8Array}) 或 $done({}) 原样放行。
 */

(function () {
  "use strict";

  // 广告标记（只在广告帖 / 推广位里出现；普通帖、普通信息流卡没有）
  var AD_TOKENS = [bytesOf("brandLotteryAd"), bytesOf("ad_show_type")];

  // ————————————————————————————————————————————————
  // 小工具
  // ————————————————————————————————————————————————

  function bytesOf(s) {
    var a = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i) & 0xff;
    return a;
  }

  function contains(buf, from, to, needle) {
    var n = needle.length;
    if (n === 0) return false;
    var first = needle[0];
    for (var i = from; i <= to - n; i++) {
      if (buf[i] !== first) continue;
      var k = 1;
      while (k < n && buf[i + k] === needle[k]) k++;
      if (k === n) return true;
    }
    return false;
  }

  function hasAdToken(buf, from, to) {
    for (var i = 0; i < AD_TOKENS.length; i++) {
      if (contains(buf, from, to, AD_TOKENS[i])) return true;
    }
    return false;
  }

  // 读 varint → [value, nextPos]
  function readVarint(buf, pos, end) {
    var result = 0;
    var shift = 0;
    var b;
    for (;;) {
      if (pos >= end) throw new Error("varint eof");
      b = buf[pos++];
      result += (b & 0x7f) * Math.pow(2, shift);
      if ((b & 0x80) === 0) break;
      shift += 7;
      if (shift > 63) throw new Error("varint too long");
    }
    return [result, pos];
  }

  function writeVarint(n) {
    var out = [];
    while (n > 127) {
      out.push((n % 128) | 128);
      n = Math.floor(n / 128);
    }
    out.push(n);
    return new Uint8Array(out);
  }

  // 解析一条消息的全部字段；返回 [{no, wire, start, vs, ve, end}]（start..end 为该字段原始字节）
  // 不支持 group（wire 3/4）→ 返回 null，调用方直接放弃改写。
  function parse(buf, from, to) {
    var fields = [];
    var i = from;
    while (i < to) {
      var start = i;
      var r = readVarint(buf, i, to);
      var key = r[0];
      i = r[1];
      var no = Math.floor(key / 8);
      var wire = key % 8;
      var vs;
      if (wire === 0) {
        vs = i;
        i = readVarint(buf, i, to)[1];
      } else if (wire === 1) {
        vs = i;
        i += 8;
      } else if (wire === 2) {
        var rl = readVarint(buf, i, to);
        i = rl[1];
        vs = i;
        i += rl[0];
      } else if (wire === 5) {
        vs = i;
        i += 4;
      } else {
        return null;
      }
      if (no === 0 || i > to) return null;
      fields.push({ no: no, wire: wire, start: start, vs: vs, ve: i, end: i });
    }
    return fields;
  }

  function concat(parts) {
    var total = 0;
    var i;
    for (i = 0; i < parts.length; i++) total += parts[i].length;
    var out = new Uint8Array(total);
    var p = 0;
    for (i = 0; i < parts.length; i++) {
      out.set(parts[i], p);
      p += parts[i].length;
    }
    return out;
  }

  // 生成一个 length-delimited 字段（tag + len + payload）
  function lenField(no, payload) {
    var t = writeVarint(no * 8 + 2);
    var l = writeVarint(payload.length);
    var head = new Uint8Array(t.length + l.length);
    head.set(t, 0);
    head.set(l, t.length);
    return concat([head, payload]);
  }

  // ————————————————————————————————————————————————
  // 过滤逻辑
  // ————————————————————————————————————————————————

  // 单条 threadList 帖：返回 true = 丢弃
  function dropThread(buf, f, opts) {
    if (hasAdToken(buf, f.vs, f.ve)) return true; // 品牌抽奖广告帖 (brandLotteryAd)
    var sub = parse(buf, f.vs, f.ve);
    if (!sub) return false; // 解析不了就保留，宁可不改
    for (var i = 0; i < sub.length; i++) {
      var sf = sub[i];
      if (sf.no === 113) return true; // ala_info：直播广告帖
      if (sf.no === 79 && opts.hideVideoPost) return true; // video_info：视频帖
    }
    return false;
  }

  // data.27：信息流卡列表（每个 item 是 field 1）。返回:
  //   false            → 没改动
  //   null             → 整个 field 27 删除（全是广告）
  //   Uint8Array       → 重建后的 field 27
  function filterFeedList(buf, f) {
    var sub = parse(buf, f.vs, f.ve);
    if (!sub) return false;
    var kept = [];
    var total = 0;
    var dropped = 0;
    for (var i = 0; i < sub.length; i++) {
      var sf = sub[i];
      if (sf.wire === 2 && sf.no === 1) {
        total++;
        if (hasAdToken(buf, sf.vs, sf.ve)) {
          dropped++;
          continue;
        }
        kept.push(buf.subarray(sf.start, sf.end));
      } else {
        kept.push(buf.subarray(sf.start, sf.end));
      }
    }
    if (!dropped) return false;
    if (dropped === total) return null;
    return lenField(27, concat(kept));
  }

  // data.9：bannerList（推荐页顶部 banner 广告位，App=field 1 / pb_banner_ad=field 5）
  // 返回 false=没改，null=整个删掉，Uint8Array=重建后的 field 9
  function filterBannerList(buf, f) {
    var sub = parse(buf, f.vs, f.ve);
    if (!sub) return false;
    var kept = [];
    var dropped = 0;
    for (var i = 0; i < sub.length; i++) {
      var sf = sub[i];
      if (sf.wire === 2 && (sf.no === 1 || sf.no === 5) && hasAdToken(buf, sf.vs, sf.ve)) {
        dropped++;
        continue;
      }
      kept.push(buf.subarray(sf.start, sf.end));
    }
    if (!dropped) return false;
    if (kept.length === 0) return null;
    return lenField(9, concat(kept));
  }

  // 过滤 data 消息
  function filterData(buf, from, to, opts) {
    var fields = parse(buf, from, to);
    if (!fields) return null;

    var parts = [];
    var changed = false;

    for (var i = 0; i < fields.length; i++) {
      var f = fields[i];
      var raw = buf.subarray(f.start, f.end);

      if (f.wire === 2 && f.no === 17) {
        // live_answer（直播 banner 广告）
        changed = true;
        continue;
      }
      if (f.wire === 2 && f.no === 9 && opts.blockPromo) {
        // 推荐页 banner 广告位
        var b9 = filterBannerList(buf, f);
        if (b9 === null) {
          changed = true;
          continue;
        }
        if (b9) {
          changed = true;
          parts.push(b9);
          continue;
        }
        parts.push(raw);
        continue;
      }
      if (f.wire === 2 && f.no === 2) {
        // threadList
        if (dropThread(buf, f, opts)) {
          changed = true;
          continue;
        }
        parts.push(raw);
        continue;
      }
      if (f.wire === 2 && f.no === 27) {
        // 信息流卡 / 推广位
        if (opts.blockPromo) {
          var r = filterFeedList(buf, f);
          if (r === null) {
            changed = true;
            continue;
          }
          if (r) {
            changed = true;
            parts.push(r);
            continue;
          }
        }
        parts.push(raw);
        continue;
      }
      parts.push(raw);
    }

    if (!changed) return null;
    return concat(parts);
  }

  // 顶层：ResponseMessage { data = field 2 }
  function transform(buf, opts) {
    var top = parse(buf, 0, buf.length);
    if (!top) return null;
    var di = -1;
    for (var i = 0; i < top.length; i++) {
      if (top[i].no === 2 && top[i].wire === 2) {
        di = i;
        break;
      }
    }
    if (di < 0) return null;
    var df = top[di];
    var nd = filterData(buf, df.vs, df.ve, opts);
    if (nd === null) return null;

    var parts = [];
    for (var j = 0; j < top.length; j++) {
      if (j === di) parts.push(lenField(2, nd));
      else parts.push(buf.subarray(top[j].start, top[j].end));
    }
    return concat(parts);
  }

  // ————————————————————————————————————————————————
  // 入口
  // ————————————————————————————————————————————————

  try {
    if (typeof $response === "undefined" || !$response || !$response.body) {
      $done({});
      return;
    }
    var st = $response.status;
    if (st !== undefined && st !== null && Number(st) !== 200) {
      $done({});
      return;
    }

    var buf = $response.body;
    if (buf instanceof ArrayBuffer) buf = new Uint8Array(buf);
    if (!(buf instanceof Uint8Array)) buf = new Uint8Array(buf);

    var opts = { blockPromo: 1, hideVideoPost: 0 };
    try {
      var arg = JSON.parse($argument || "{}");
      if ("blockPromo" in arg) opts.blockPromo = arg.blockPromo ? 1 : 0;
      if ("hideVideoPost" in arg) opts.hideVideoPost = arg.hideVideoPost ? 1 : 0;
    } catch (e) {
      /* ignore */
    }
    try {
      // 贴吧 Lite 的「设置」页（tbpure/settings → json.js）把开关写在这个 key 里；
      // 若用户改过「屏蔽推荐页视频帖」，以它为准。
      var cfg = JSON.parse($persistentStore.read("TiebaConfig") || "{}");
      if ("hideVideoPost" in cfg) opts.hideVideoPost = cfg.hideVideoPost ? 1 : 0;
    } catch (e) {
      /* ignore */
    }

    var out = transform(buf, opts);
    if (!out) {
      $done({});
      return;
    }
    console.log(
      "[贴吧·至尊] personalized proto rewritten: " +
        buf.length +
        " → " +
        out.length +
        " bytes (promo=" +
        opts.blockPromo +
        ", hideVideo=" +
        opts.hideVideoPost +
        ")"
    );
    $done({ body: out });
  } catch (err) {
    console.log("[贴吧·至尊] personalized script error: " + (err && err.message ? err.message : err));
    $done({});
  }
})();
