/**
 * BaiduPanUltimate — 百度网盘 · 至尊终极版 —— Surge http-request / http-response 脚本
 * version 1.1.0 · 2026-12-31 · built by ENI for LO
 *
 * 整合来源（思路/字段依据）：
 *   · chxm1023  Rewrite/bdcloud.js            —— SVIP 会员信息 / 皮肤 / 容量 / 等级
 *   · ddgksf2013 bdpan.ads.js / bdpan.unlock.js —— 广告配置 / 游戏中心 / 倍速（UA 分发，字段偏旧，仅参考接口）
 *   · yisaings/surge baidupan-ad.js            —— 开屏/弹窗/金刚区/任务卡
 *   · ifonly-cccc/loon-adblock BaiduPanQuiet   —— 13.40.5 实测：灵感、通知、游戏中心、配置缓存
 *   · misakayyds/shadowrocket-modules          —— 广告 SDK 面
 *   · LO 2026-12-31 真机抓包 2026-12-31-114138（iOS 百度网盘 13.40.5）
 *
 * $argument: {"svip":1,"speed":1,"notices":1,"inspiration":1,"gamecenter":1}
 *   1 = 开 0 = 关；缺省全开。
 */

(function () {
  'use strict';

  var URL = $request.url;
  var PATH = URL.split('#')[0].split('?')[0].replace(/^https?:\/\/[^/]+/, '');
  var IS_REQUEST = (typeof $response === 'undefined' || $response === null);
  var RAW = IS_REQUEST ? '' : ($response.body || '');
  var ARG = {};
  try {
    ARG = (typeof $argument === 'string' && $argument) ? JSON.parse($argument) : ($argument || {});
  } catch (e) { ARG = {}; }
  function on(k) { return ARG[k] === undefined ? true : !(ARG[k] === 0 || ARG[k] === '0' || ARG[k] === false); }

  // ───────────────────────────── helpers ─────────────────────────────
  function isObj(x) { return !!x && typeof x === 'object' && !(x instanceof Array); }
  function mergeObj(t, s) { if (isObj(t) && isObj(s)) { for (var k in s) if (Object.prototype.hasOwnProperty.call(s, k)) t[k] = s[k]; } return t; }
  function setStatus(o) { if (isObj(o)) o.status = 1; return o; }
  function qs(u) {
    var out = {}, i = u.indexOf('?');
    if (i < 0) return out;
    var parts = u.slice(i + 1).split('#')[0].split('&');
    for (var j = 0; j < parts.length; j++) {
      if (!parts[j]) continue;
      var eq = parts[j].indexOf('=');
      var k = eq < 0 ? parts[j] : parts[j].slice(0, eq);
      var v = eq < 0 ? '' : parts[j].slice(eq + 1);
      try { out[decodeURIComponent(k)] = decodeURIComponent(v.replace(/\+/g, ' ')); } catch (e) { out[k] = v; }
    }
    return out;
  }
  function str(v, d) { return typeof v === 'string' ? v : (v === undefined || v === null ? (d || '') : String(v)); }
  function num(v) { var n = Number(v); return isFinite(n) ? n : 0; }

  var FOREVER = 4092599349;            // 2099-09-09
  var SVIP10_PRODUCT_ID = '5977740735232710512';
  var Q = qs(URL);
  var METHOD = str(Q.method).toLowerCase();
  var json = null, isJson = true;
  try { json = JSON.parse(RAW); } catch (e) { isJson = false; }

  var changed = false;

  // ══════════════════════════════════════════════════════════════════
  // 一、SVIP 特权（会员信息 / 卡片 / 等级 / 皮肤 / 容量 / 登录态）
  // ══════════════════════════════════════════════════════════════════
  var VIP_TIP = {
    emotional_tip_front: 'SVIP10至：2099-09-09',
    expired_tip: 'SVIP10至：2099-09-09',
    guide_tip: ['已开通 · 尊享原画视频备份和在线解压特权'],
    status: 1
  };
  var ICON_VIP = 'https://internal-amis-res.cdn.bcebos.com/images/2019-8/1566452237582/78b88bf113b7.png';
  var ICON_SVIP = 'https://internal-amis-res.cdn.bcebos.com/images/2019-8/1566452115696/38c1d743bfe9.png';

  function level_info_patch(d) {
    if (isObj(d.level_info)) {
      mergeObj(d.level_info, {
        history_value: 99999, current_level: 10, last_manual_collection_time: 0,
        current_value: 100000, history_level: 10, v10_id: '999999999'
      });
      changed = true;
    }
  }

  // /rest/2.0/membership/user（vipcard 等返回 vip/svip 对象）
  function applyVipBase(d) {
    if (isObj(d.level_info)) level_info_patch(d);
    if (isObj(d.vip)) {
      mergeObj(d.vip, VIP_TIP);
      d.vip.identity_icon_list = [ICON_VIP];
      changed = true;
    }
    if (isObj(d.svip)) {
      mergeObj(d.svip, VIP_TIP);
      d.svip.identity_icon_list = [ICON_SVIP];
      changed = true;
    }
    ['netdisk_common_listening_notes_vip', 'vipv2', 'scan_vip'].forEach(function (k) { setStatus(d[k]); });
    return d;
  }

  // method=usercard —— 「我的」页会员卡
  function applyUserCard(d) {
    if (!isObj(d.data)) d.data = {};
    mergeObj(d.data, {
      button: { text: '去续费', tab_link: 'https://pan.baidu.com/wap/vip/user?activeTab=svip&from=myvip3' },
      role_text: { text_price: '权益持续尊享中', text_price_day: '', text_price_month: '' },
      jump_button: { link: 'https://pan.baidu.com/wap/vip/user?activeTab=svip&from=myvip3', text: '立即续费' },
      title: 'SVIP10',
      is_purchased_svip: true,
      benefit_list: [{}],
      privilege_list: [
        { icon: 'https://staticsns.cdn.bcebos.com/amis/2026-1/1768362604584/%E8%A7%A3%E5%8E%8B.png', idol_icon: 'https://staticsns.cdn.bcebos.com/amis/2026-1/1768362776126/%E8%A7%A3%E5%8E%8B.png', description: '', top_title: '20G解压' },
        { icon: 'https://staticsns.cdn.bcebos.com/amis/2026-1/1768362605168/%E6%96%87%E4%BB%B6%E4%B8%8A%E4%BC%A0.png', idol_icon: 'https://staticsns.cdn.bcebos.com/amis/2026-1/1768362777165/%E6%96%87%E4%BB%B6%E4%B8%8A%E4%BC%A0.png', description: '', top_title: '2048G上传' },
        { icon: 'https://staticsns.cdn.bcebos.com/amis/2026-1/1768362605691/%E8%BD%AC%E5%AD%98%E6%95%B0.png', idol_icon: 'https://staticsns.cdn.bcebos.com/amis/2026-1/1768362777655/%E8%BD%AC%E5%AD%98%E6%95%B0.png', description: '', top_title: '30万转存' },
        { icon: 'https://staticsns.cdn.bcebos.com/amis/2026-1/1768362604807/%E7%A9%BA%E9%97%B4.png', idol_icon: 'https://staticsns.cdn.bcebos.com/amis/2026-1/1768362776581/%E7%A9%BA%E9%97%B4.png', description: '', top_title: '30T空间' }
      ]
    });
    changed = true;
    return d;
  }

  // method=guide（或无 method 的 GET）—— 会员中心状态栏
  function applyVipCenter(d) {
    mergeObj(d, {
      status_data: 'SVIP10至：2099-09-09',
      status_data_arr: ['SVIP10至：2099-09-09'],
      user_status: 2,
      user_type: 'svip',
      reminder: {},
      guide_data: {
        action_url: '', title: '超级会员SVIP', title_action_url: '',
        content: '已拥有极速下载+视频倍速等78项特权',
        button: { text: '等级升级', action_url: 'https://pan.baidu.com/wap/vip/user?from=myvip3#svip' }
      }
    });
    // 升级引导类字段：删掉（不是会员状态，是推销）
    delete d.tips_data; delete d.tips_data_list; delete d.v10_guide; delete d.new_guide_data;
    if (isObj(d.level_info)) level_info_patch(d);
    changed = true;
    return d;
  }

  // method=query —— 会员产品信息（决定客户端认为你「买了什么」）
  function applyProductInfo(d) {
    var ut = {};
    try { ut = JSON.parse(d.user_tag || '{}'); } catch (e) { ut = {}; }
    if (!isObj(ut)) ut = {};
    mergeObj(ut, {
      is_vip: 1, is_svip: 1, is_vipv2: 1, is_vip_v2: 1, is_svip_sign: 1, is_vipv2_sign: 1,
      is_scan_vip_sign: 1, is_listen_sign: 1, has_buy_record: 1, has_vip_buy_record: 1,
      has_vipv2_buy_record: 1, has_svip_buy_record: 1, has_buy_vip_svip_record: 1,
      last_vip_type: 1, listen_note_auto_gifted: 1,
      last_vip_svip_end_time: FOREVER, last_svip_end_time: FOREVER, last_vip_end_time: FOREVER,
      last_vipv2_end_time: FOREVER, last_v10_end_time: FOREVER, last_scan_vip_end_time: FOREVER,
      last_listen_vip_end_time: FOREVER, notice_user_type: 2, notice_user_status: 3
    });
    d.user_tag = JSON.stringify(ut);

    var product = { detail_cluster: 'svip', expired_time: FOREVER, cluster: 'vip', product_type: 'vip2_1m_auto' };
    d.current_product = isObj(d.current_product) ? mergeObj(d.current_product, mergeObj({ product_id: SVIP10_PRODUCT_ID }, product)) : mergeObj({}, mergeObj({ product_id: SVIP10_PRODUCT_ID }, product));
    d.current_product_v2 = isObj(d.current_product_v2) ? mergeObj(d.current_product_v2, mergeObj({ product_id: SVIP10_PRODUCT_ID }, product)) : mergeObj({}, mergeObj({ product_id: SVIP10_PRODUCT_ID }, product));
    d.previous_product = product;
    d.previous_product_v2 = product;
    d.previous_product_cluster = product;
    if (!(d.product_infos instanceof Array)) d.product_infos = [];
    var hasSvip = false;
    for (var i = 0; i < d.product_infos.length; i++) {
      var p = d.product_infos[i];
      if (isObj(p) && (p.detail_cluster === 'svip' || p.cluster === 'vip')) {
        hasSvip = true;
        p.end_time = FOREVER;
        p.product_id = p.product_id || SVIP10_PRODUCT_ID;
        p.status = 0;
      }
    }
    if (!hasSvip) {
      d.product_infos.push({
        auto_upgrade_to_svip: 0, buy_description: '', buy_time: '0', cluster: 'vip', cur_svip_type: 'year',
        detail_cluster: 'svip', end_time: FOREVER, function_num: 0, product_description: '',
        product_id: SVIP10_PRODUCT_ID, product_name: 'svip2_nd', start_time: 1772553599, status: 0
      });
    }
    if (isObj(d.level_info)) level_info_patch(d);
    changed = true;
    return d;
  }

  // method=privilegequery —— 把「0 次」的权益全部改成可用
  function applyPrivilege(d) {
    if (d.privilege_list instanceof Array) {
      for (var i = 0; i < d.privilege_list.length; i++) {
        var p = d.privilege_list[i];
        if (!isObj(p)) continue;
        if (num(p.privilege_value) <= 0) { p.privilege_value = 1; changed = true; }
        if (num(p.free_count) === 0 && num(p.is_limitedfree) === 0) { p.free_count = -1; changed = true; }
      }
    }
    return d;
  }

  // method=identify
  function applyIdentify(d) { d.identity = 3; changed = true; return d; }

  // /rest/2.0/membership/user/info —— 用户信息里的会员标记
  function applyUserInfo(d) {
    if (!isObj(d.user_info)) d.user_info = {};
    mergeObj(d.user_info, { is_svip: 1, is_vip: 1, is_vip_v2: 1, is_vip_v2_new: 1, is_scan_vip: 1 });
    changed = true;
    return d;
  }

  // /api/user/getinfo —— 记录里的等级
  function applyGetInfo(d) {
    if (d.records instanceof Array) {
      for (var i = 0; i < d.records.length; i++) {
        var r = d.records[i];
        if (isObj(r)) { r.vip_point = 30; r.vip_type = 10; r.vip_level = 10; r.svip10_id = SVIP10_PRODUCT_ID; }
      }
      changed = true;
    }
    return d;
  }

  // /api/loginstatus（大小写两种都见过）
  function applyLoginStatus(d) {
    if (isObj(d.login_info)) {
      mergeObj(d.login_info, { vip_type: '2', vip_identity: '10', vip_level: 10, vip_point: 30, svip10_id: SVIP10_PRODUCT_ID });
    }
    changed = true;
    return d;
  }

  // /act/v2/skin/inuse —— SVIP10 专属皮肤
  function applySkinInuse(d) {
    d.errno = 0; d.show_msg = '';
    d.list = [{
      id: 844, name: 'SVIP 10专属皮肤', type: 1000, is_used: 1, level: 10,
      my_img: 'https://staticsns.cdn.bcebos.com/amis/2022-11/1669035586014/SVIP10%E4%BC%9A%E5%91%98%E5%8D%A1%E8%83%8C%E6%99%AF%E7%9A%AE%E8%82%A4.png',
      member_img: 'https://staticsns.cdn.bcebos.com/amis/2022-11/1669043967414/SVIP10%E4%BC%9A%E5%91%98%E5%8D%A1%E7%9A%AE%E8%82%A4%E8%AE%BE%E7%BD%AE%E9%A1%B5.png'
    }];
    changed = true;
    return d;
  }

  // /api/account/getprivilege
  function applyAccountPrivilege(d) {
    if (!isObj(d.data)) d.data = {};
    d.data.isplay = 1; d.data.overcount = 0;
    changed = true;
    return d;
  }

  // /coins/taskcenter/homensr —— 金币任务页
  function applyHomensr(d) {
    if (!isObj(d.data)) return d;
    var x = d.data;
    x.is_svip = 1; x.is_valid_svip = 1; x.is_svip_last = 1; x.is_valid_svip_last = 1;
    x.signed = 1; x.signin_days = 9999; x.points_balance = 999999;
    x.sign_double_reward = 1; x.wait_svip_reward = 1; x.interval_days = 0; x.countdown = 0;
    x.coins_center_popup = 0;
    if (x.prize_line instanceof Array) {
      for (var i = 0; i < x.prize_line.length; i++) {
        var it = x.prize_line[i];
        if (isObj(it)) { it.points = 30; if (isObj(it.svip)) { it.svip.received = 1; it.svip.is_finally_award = 1; it.svip.name = 'SVIP专属奖励'; } }
      }
    }
    changed = true;
    return d;
  }

  // /api/quota —— 30T 容量（显示用）
  function applyQuota(d) {
    d.total = 32985348833280; d.free = 32985348833280;
    changed = true;
    return d;
  }

  // /wap/vip/* HTML 页面（非 JSON）
  function patchVipHtml(body) {
    var out = body
      .replace(/"is_vip":\d+/g, '"is_vip":1')
      .replace(/"is_svip":\d+/g, '"is_svip":1')
      .replace(/"is_vip_v2":\d+/g, '"is_vip_v2":1')
      .replace(/"is_vip_v2_new":\d+/g, '"is_vip_v2_new":1')
      .replace(/"is_mvip":\d+/g, '"is_mvip":1')
      .replace(/"vipsid":\d+/g, '"vipsid":1')
      .replace(/"is_scan_vip":\d+/g, '"is_scan_vip":1')
      .replace(/"is_plus_buy":\d+/g, '"is_plus_buy":1')
      .replace(/"plus_buy_hit":\d+/g, '"plus_buy_hit":1')
      .replace(/"isAutoRenew":\d+/g, '"isAutoRenew":1')
      .replace(/"isVolumeAutoRenew":\d+/g, '"isVolumeAutoRenew":1')
      .replace(/"isScanVipAutoRenew":\d+/g, '"isScanVipAutoRenew":1')
      .replace(/"mvipAutoRenewStatus":\d+/g, '"mvipAutoRenewStatus":1')
      .replace(/"privilegecard_work":\d+/g, '"privilegecard_work":1')
      .replace(/"privilegecard_life":\d+/g, '"privilegecard_life":1')
      .replace(/"privilegecard_audio_visual":\d+/g, '"privilegecard_audio_visual":1')
      .replace(/"expVolumeVideoAd":\d+/g, '"expVolumeVideoAd":0');
    return out;
  }
  // ══════════════════════════════════════════════════════════════════
  // 二、广告 / 推广 / 弹窗 / 游戏中心 / 灵感 / 下载提速
  // ══════════════════════════════════════════════════════════════════

  // 公告、新手引导 —— 清空列表（「考试报名要证件照？」这类引导弹窗就在这里）
  function clearNoticeList(d) {
    if (isObj(d.data) && 'list' in d.data) { d.data.list = []; changed = true; }
    else if (d.data instanceof Array) { d.data = []; changed = true; }
    return d;
  }

  // 首页「灵感」/「猜你想用」卡片（/aisearch/kukuai/inspirationcards，200 张/页）
  function clearInspiration(d) {
    var dirty = !(d.list instanceof Array) || d.list.length > 0 || d.has_more !== false ||
      (typeof d.page !== 'undefined' && d.page !== 0);
    d.list = [];
    d.has_more = false;
    if (typeof d.page !== 'undefined') d.page = 0;
    if (dirty) changed = true;
    return d;
  }

  // /act/v2/gamecenter/* —— 「我的」页游戏中心推荐
  function cleanGameCenter(d) {
    if (!isObj(d)) return d;
    if (PATH.indexOf('/act/v2/gamecenter/recommend') === 0) {
      if (isObj(d.data)) { d.data.info = []; changed = true; }
      else if (!d.data) { d.data = { info: [] }; changed = true; }
    } else if (PATH.indexOf('/act/v2/gamecenter/historyplay') === 0) {
      if (d.data instanceof Array) { d.data = []; changed = true; }
    } else if (PATH.indexOf('/act/v2/gamecenter/gametaskinfo') === 0) {
      if (isObj(d.data)) {
        d.data.task_list = [];
        d.data.curr_playtime = 0; d.data.curr_process = 0;
        d.data.is_new_user = false; d.data.new_user_stage = 0;
        changed = true;
      }
    }
    return d;
  }

  // /cms/config · p2sp_time_sharing —— 下载提速（P2P 加速）配置强制 SVIP 档
  function boostP2sp(d) {
    if (!isObj(d) || !isObj(d.cfg) || !isObj(d.cfg.p2sp_time_sharing)) return d;
    var c = d.cfg.p2sp_time_sharing;
    c.enable = 1;
    c.user_type = 'svip';
    c.total_limit_enable = 1;
    if (num(c.p2p_high_speed) < 10485760) c.p2p_high_speed = 10485760;
    if (num(c.p2p_low_speed) < 1048576) c.p2p_low_speed = 1048576;
    if (num(c.p2p_only_speed) < 104857600) c.p2p_only_speed = 104857600;
    if (num(c.p2s_low_speed) < 10485760) c.p2s_low_speed = 10485760;
    if (num(c.p2s_limit_speed) < 104857600) c.p2s_limit_speed = 104857600;
    if (num(c.total_limit_speed) < 104857600) c.total_limit_speed = 104857600;
    changed = true;
    return d;
  }

  // ── getsyscfg 请求侧：把 bdnc_commerce_config_area 组的 cfg_version 归零，逼服务端重发该组
  //    （iOS 13.40.5 按组缓存配置；不归零的话 App 会一直用缓存里的旧游戏中心文案）
  function zeroCommerceVersion(x) {
    if (!x || x.indexOf('bdnc_commerce_config_area') < 0) return x;
    // percent-encoded（URL query / 表单 body）
    x = x.replace(/(bdnc_commerce_config_area%22%2C%22cfg_version%22%3A)\d+/g, function (m, p1) { return p1 + '0'; });
    x = x.replace(/(%22cfg_version%22%3A)\d+(%2C%22cfg_category_key%22%3A%22bdnc_commerce_config_area%22)/g, function (m, p1, p3) { return p1 + '0' + p3; });
    // raw JSON（两种键顺序）
    x = x.replace(/("cfg_category_key"\s*:\s*"bdnc_commerce_config_area"\s*,\s*"cfg_version"\s*:\s*)\d+/g, function (m, p1) { return p1 + '0'; });
    x = x.replace(/("cfg_version"\s*:\s*)\d+(\s*,\s*"cfg_category_key"\s*:\s*"bdnc_commerce_config_area")/g, function (m, p1, p3) { return p1 + '0' + p3; });
    return x;
  }
  function forceCommerceRefresh() {
    var u = $request.url || '';
    var b = (typeof $request.body === 'string' && $request.body) || '';
    var out = {};
    var nu = zeroCommerceVersion(u);
    if (nu !== u) out.url = nu;
    var nb = zeroCommerceVersion(b);
    if (nb !== b) out.body = nb;
    return out;
  }

  // ── getsyscfg 响应侧：删掉「我的页面-游戏中心配置」节点，清空开屏竞价，保留激励视频节点
  var SPLASH_AREAS = ['iphone_splash_cold_bidding_config_area', 'iphone_splash_hot_bidding_config_area'];
  function sanitizeSysCfg(d) {
    var dirty = false;
    function walk(node) {
      if (node instanceof Array) { for (var i = 0; i < node.length; i++) walk(node[i]); return; }
      if (!isObj(node)) return;
      for (var i = 0; i < SPLASH_AREAS.length; i++) {
        var k = SPLASH_AREAS[i];
        if (k in node && isObj(node[k]) && Object.keys(node[k]).length) { node[k] = {}; dirty = true; }
      }
      if (isObj(node.business_ad_config_area) && node.business_ad_config_area.cfg_list instanceof Array) {
        var kept = node.business_ad_config_area.cfg_list.filter(function (n) {
          return isObj(n) && (n.node_key === 'reward_video_alert_config_node' || n.node_key === 'reward_video_display_node');
        });
        if (kept.length !== node.business_ad_config_area.cfg_list.length) { node.business_ad_config_area.cfg_list = kept; dirty = true; }
      }
      if (typeof node.bdnc_commerce_config_area === 'string') {
        try {
          var parsed = JSON.parse(node.bdnc_commerce_config_area);
          walk(parsed);
          node.bdnc_commerce_config_area = JSON.stringify(parsed);
        } catch (e) {}
      }
      if (node.cfg_list instanceof Array) {
        var keep = node.cfg_list.filter(function (item) {
          if (!isObj(item)) return true;
          var nk = str(item.node_key).toLowerCase();
          var nm = str(item.node_name);
          if (/gamecenter|game_center|tasksystem|task_system|taskcenter|task_center|taskscore/.test(nk) ||
              nm.indexOf('游戏中心') >= 0 || nm.indexOf('任务系统') >= 0 || nm.indexOf('金币') >= 0) { dirty = true; return false; }
          return true;
        });
        node.cfg_list = keep;
      }
      for (var kk in node) if (Object.prototype.hasOwnProperty.call(node, kk)) walk(node[kk]);
    }
    walk(d);
    return dirty;
  }

  // ══════════════════════════════════════════════════════════════════
  // 三、路由
  // ══════════════════════════════════════════════════════════════════

  // http-request（只有 getsyscfg 走这条）
  if (IS_REQUEST) {
    if (PATH === '/api/getsyscfg' && on('gamecenter')) {
      var patch = forceCommerceRefresh();
      if (patch.url || patch.body) { $done(patch); return; }
    }
    $done({});
    return;
  }

  if (isJson && isObj(json)) {

    if (PATH === '/api/getsyscfg') {
      if (on('gamecenter') && sanitizeSysCfg(json)) changed = true;

    } else if (PATH === '/rest/2.0/membership/user/info') {
      if (on('svip')) applyUserInfo(json);

    } else if (PATH === '/rest/2.0/membership/user') {
      if (METHOD === 'gamecenter') {
        if (on('gamecenter')) { json = { errno: 0 }; changed = true; }
      } else if (on('svip')) {
        if (METHOD === 'usercard') applyUserCard(json);
        else if (METHOD === 'query') applyProductInfo(json);
        else if (METHOD === 'vipcard') applyVipBase(json);
        else if (METHOD === 'privilegequery') applyPrivilege(json);
        else if (METHOD === 'identify') applyIdentify(json);
        else if (METHOD === 'guide' || !METHOD) applyVipCenter(json);
        else applyVipBase(json);
      }

    } else if (PATH === '/api/user/getinfo') {
      if (on('svip')) applyGetInfo(json);

    } else if (/^\/api\/login[sS]tatus$/.test(PATH)) {
      if (on('svip')) applyLoginStatus(json);

    } else if (PATH === '/act/v2/skin/inuse') {
      if (on('svip')) applySkinInuse(json);

    } else if (PATH === '/api/account/getprivilege') {
      if (on('svip')) applyAccountPrivilege(json);

    } else if (PATH === '/coins/taskcenter/homensr') {
      if (on('svip')) applyHomensr(json);

    } else if (PATH === '/api/quota') {
      if (on('svip')) applyQuota(json);

    } else if (PATH === '/cms/config') {
      if (on('speed')) boostP2sp(json);

    } else if (PATH === '/api/notice/list' || PATH === '/backtofront/funcguide/list') {
      if (on('notices')) clearNoticeList(json);

    } else if (PATH === '/aisearch/kukuai/inspirationcards') {
      if (on('inspiration')) clearInspiration(json);

    } else if (/^\/act\/v2\/gamecenter\//.test(PATH)) {
      if (on('gamecenter')) cleanGameCenter(json);

    } else if (PATH === '/act/api/conf') {
      if (on('gamecenter') && json.data instanceof Array) { json.data = []; changed = true; }
    }
  }

  // wap/vip H5 页（非 JSON）
  if (!isJson && on('svip') && /^\/wap\/vip\//.test(PATH) && typeof RAW === 'string' && RAW) {
    var html = patchVipHtml(RAW);
    if (html !== RAW) { $done({ body: html }); return; }
  }

  if (changed) { $done({ body: JSON.stringify(json) }); return; }
  $done({});
})();

