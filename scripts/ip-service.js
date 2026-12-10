/**
 * Stash 第三方服务 - IP 纯净度与风险深度检测 (精致排版版 v2)
 * 支持模块 (通过 tile argument 传入):
 *   module=overview | scenario | asn | tech | intel | risk | all
 * 支持长按代理节点单独检测，点击任意卡片跳转完整可视化报告页
 */

const DASHBOARD_BASE = "https://zhang0022.github.io/stash-ip-service/";

const COUNTRY_ZH = {
  US: "美国", GB: "英国", UK: "英国", JP: "日本", SG: "新加坡", HK: "中国香港",
  TW: "中国台湾", MO: "中国澳门", CN: "中国", KR: "韩国", DE: "德国", FR: "法国",
  NL: "荷兰", LU: "卢森堡", CA: "加拿大", AU: "澳大利亚", CH: "瑞士", SE: "瑞典",
  NO: "挪威", FI: "芬兰", DK: "丹麦", IE: "爱尔兰", IT: "意大利", ES: "西班牙",
  PT: "葡萄牙", PL: "波兰", CZ: "捷克", AT: "奥地利", BE: "比利时", RU: "俄罗斯",
  UA: "乌克兰", TR: "土耳其", IN: "印度", ID: "印度尼西亚", MY: "马来西亚",
  TH: "泰国", VN: "越南", PH: "菲律宾", BR: "巴西", AR: "阿根廷", MX: "墨西哥",
  CL: "智利", CO: "哥伦比亚", ZA: "南非", AE: "阿联酋", IL: "以色列", SA: "沙特",
  NZ: "新西兰", RO: "罗马尼亚", BG: "保加利亚", HU: "匈牙利", GR: "希腊",
  SC: "塞舌尔", CY: "塞浦路斯", MT: "马耳他", EE: "爱沙尼亚", LV: "拉脱维亚",
  LT: "立陶宛", IS: "冰岛", PA: "巴拿马", VG: "英属维尔京群岛", KY: "开曼群岛",
};

function getFlagEmoji(code) {
  if (!code || code.length !== 2) return "🌐";
  const upper = code.toUpperCase();
  const pts = [...upper].map((c) => 127397 + c.charCodeAt(0));
  return String.fromCodePoint(...pts);
}

function getCountryZh(code, fallback) {
  if (!code) return fallback || "未知";
  const upper = code.toUpperCase();
  return COUNTRY_ZH[upper] || fallback || upper;
}

function parseArgs(raw) {
  const result = {};
  if (!raw || typeof raw !== "string") return result;
  raw.split("&").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > -1) {
      result[decodeURIComponent(part.slice(0, idx).trim())] = decodeURIComponent(
        part.slice(idx + 1).trim()
      );
    } else if (part.trim()) {
      result[part.trim()] = "true";
    }
  });
  return result;
}

function httpGetJson(url, timeoutMs = 4500) {
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        resolve(null);
      }
    }, timeoutMs);

    try {
      $httpClient.get(
        {
          url,
          timeout: Math.ceil(timeoutMs / 1000),
          headers: {
            "User-Agent": "Stash/3.2",
            Accept: "application/json",
          },
        },
        (error, response, data) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (error || !data) {
            resolve(null);
            return;
          }
          const status = response ? response.status || response.statusCode || 200 : 200;
          if (status >= 400) {
            resolve(null);
            return;
          }
          try {
            resolve(typeof data === "string" ? JSON.parse(data) : data);
          } catch (_) {
            resolve(null);
          }
        }
      );
    } catch (_) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve(null);
      }
    }
  });
}

function isBogonIP(ip) {
  if (!ip) return false;
  if (ip.includes(":")) {
    const lower = ip.toLowerCase();
    return (
      lower === "::1" ||
      lower.startsWith("fe80:") ||
      lower.startsWith("fc") ||
      lower.startsWith("fd") ||
      lower.startsWith("ff")
    );
  }
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function toReverseDnsName(ip) {
  if (!ip) return null;
  if (!ip.includes(":")) {
    const parts = ip.split(".");
    if (parts.length === 4) {
      return parts.reverse().join(".") + ".in-addr.arpa";
    }
    return null;
  }
  try {
    const halves = ip.split("::");
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves.length > 1 && halves[1] ? halves[1].split(":") : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    const full = [...left, ...Array(missing).fill("0"), ...right].map((g) =>
      g.padStart(4, "0")
    );
    return full.join("").split("").reverse().join(".") + ".ip6.arpa";
  } catch (_) {
    return null;
  }
}

function formatNumber(n) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return "-";
  return Number(n).toLocaleString("en-US");
}

function clamp(val, min, max) {
  return Math.max(min, Math.min(max, val));
}

function renderBar(pct, width = 10) {
  const filled = clamp(Math.round((pct / 100) * width), 0, width);
  return "█".repeat(filled) + "░".repeat(width - filled);
}

function getPurityLevel(purity) {
  if (purity >= 85) return { label: "极度纯净", dot: "🟢", color: "#15803D" };
  if (purity >= 75) return { label: "纯净", dot: "🟢", color: "#15803D" };
  if (purity >= 60) return { label: "良好", dot: "🔵", color: "#1D4ED8" };
  if (purity >= 40) return { label: "一般", dot: "🟠", color: "#B45309" };
  return { label: "高危", dot: "🔴", color: "#B91C1C" };
}

function getAbuseLevel(fraudScore) {
  if (fraudScore <= 15) return { label: "极度纯净", dot: "🟢" };
  if (fraudScore <= 30) return { label: "纯净", dot: "🟢" };
  if (fraudScore <= 50) return { label: "低风险", dot: "🟡" };
  if (fraudScore <= 75) return { label: "中风险", dot: "🟠" };
  return { label: "高风险", dot: "🔴" };
}

function getScenarioBadge(score) {
  if (score >= 8) return { dot: "🟢", label: "强推" };
  if (score >= 6) return { dot: "🟢", label: "推荐" };
  if (score >= 5) return { dot: "🟡", label: "可试" };
  return { dot: "🟠", label: "慎用" };
}

function buildMetrics(ippure, ipguide, ipquery, peering) {
  const ip =
    (ippure && ippure.ip) ||
    (ipguide && ipguide.ip) ||
    (ipquery && ipquery.ip) ||
    "未知";

  const countryCode =
    (ippure && ippure.countryCode) ||
    (ipquery && ipquery.location && ipquery.location.country_code) ||
    "";
  const countryEn =
    (ippure && ippure.country) ||
    (ipguide && ipguide.location && ipguide.location.country) ||
    (ipquery && ipquery.location && ipquery.location.country) ||
    "未知";
  const region =
    (ippure && ippure.region) ||
    (ipquery && ipquery.location && ipquery.location.state) ||
    "";
  const city =
    (ippure && ippure.city) ||
    (ipguide && ipguide.location && ipguide.location.city) ||
    (ipquery && ipquery.location && ipquery.location.city) ||
    "";

  const asnObj = ipguide && ipguide.network && ipguide.network.autonomous_system;
  let asnNum = (ippure && ippure.asn) || (asnObj && asnObj.asn) || null;
  if (!asnNum && ipquery && ipquery.isp && ipquery.isp.asn) {
    const m = String(ipquery.isp.asn).match(/\d+/);
    if (m) asnNum = Number(m[0]);
  }
  const asnCountry = (asnObj && asnObj.country) || "";
  const rir = (asnObj && asnObj.rir) || "-";
  const cidr = (ipguide && ipguide.network && ipguide.network.cidr) || "-";
  const org =
    (ippure && ippure.asOrganization) ||
    (ipquery && ipquery.isp && ipquery.isp.org) ||
    (asnObj && asnObj.organization) ||
    "-";

  const risk = (ipquery && ipquery.risk) || {};
  const isVpn = Boolean(risk.is_vpn);
  const isProxy = Boolean(risk.is_proxy);
  const isTor = Boolean(risk.is_tor);
  const isMobile = Boolean(risk.is_mobile);

  let isResidential = false;
  let isDatacenter = false;
  if (ippure && typeof ippure.isResidential === "boolean") {
    isResidential = ippure.isResidential;
    isDatacenter = !ippure.isResidential || Boolean(risk.is_datacenter);
  } else {
    isDatacenter = Boolean(risk.is_datacenter);
    isResidential = !isDatacenter && !isVpn && !isProxy && !isTor;
  }

  const isBroadcast =
    ippure && typeof ippure.isBroadcast === "boolean"
      ? ippure.isBroadcast
      : Boolean(asnCountry && countryCode && asnCountry.toUpperCase() !== countryCode.toUpperCase());

  let fraudScore;
  if (ippure && typeof ippure.fraudScore === "number") {
    fraudScore = clamp(Math.round(ippure.fraudScore), 0, 100);
  } else {
    let base = typeof risk.risk_score === "number" ? risk.risk_score : 0;
    if (isDatacenter) base += 18;
    if (isBroadcast) base += 6;
    if (isVpn) base += 30;
    if (isProxy) base += 35;
    if (isTor) base += 50;
    fraudScore = clamp(Math.round(base), 0, 100);
  }
  const purity = clamp(100 - fraudScore, 0, 100);

  const pdbType =
    peering && peering.data && peering.data[0] ? peering.data[0].info_type : "";
  const carrierType = isMobile
    ? "Mobile"
    : isResidential && !isDatacenter
    ? "ISP"
    : "Hosting";
  const asnTypeLabel = isMobile
    ? "mobile (移动网络)"
    : isResidential && !isDatacenter
    ? "isp (宽带接入)"
    : pdbType === "Content"
    ? "hosting (机房/托管)"
    : "hosting (机房/托管)";
  const ipTag = isMobile ? "移动IP" : isResidential && !isDatacenter ? "住宅IP" : "机房IP";

  let botPct = 10;
  if (isDatacenter) botPct += 52;
  if (isBroadcast) botPct += 8;
  botPct += Math.round(fraudScore * 0.35);
  if (isVpn) botPct += 12;
  if (isProxy) botPct += 18;
  if (isTor) botPct += 25;
  botPct = clamp(botPct, 5, 96);
  const humanPct = 100 - botPct;
  const trafficTag =
    botPct >= 65 ? "机器偏多" : botPct >= 35 ? "人机混合" : "真人为主";

  const calcScore = (mode) => {
    let s = 9.5;
    if (mode === "tiktok" || mode === "social") {
      if (isDatacenter) s -= 4.2;
      if (isBroadcast) s -= 1.0;
      if (isVpn) s -= 2.0;
      if (isProxy) s -= 2.5;
      if (isTor) s -= 4.0;
      s -= fraudScore / 35;
    } else {
      if (isDatacenter) s -= 3.2;
      if (isBroadcast) s -= 0.7;
      if (isVpn) s -= 2.0;
      if (isProxy) s -= 2.5;
      if (isTor) s -= 4.0;
      if (["CN", "HK", "RU", "KP", "IR"].includes(countryCode.toUpperCase())) {
        s -= 4.5;
      }
      s -= fraudScore / 35;
    }
    return clamp(Math.round(s), 1, 10);
  };

  const tiktokScore = calcScore("tiktok");
  const socialScore = calcScore("social");
  const aiScore = calcScore("ai");

  const isCrawler = (isProxy && fraudScore >= 60) || fraudScore >= 85;
  const riskFlags = [];
  if (isVpn) riskFlags.push("VPN");
  if (isProxy) riskFlags.push("代理");
  if (isTor) riskFlags.push("Tor");
  if (isCrawler) riskFlags.push("爬虫");

  const dashboardParams = [`ip=${encodeURIComponent(ip)}`];
  if (ippure && typeof ippure.fraudScore === "number") {
    dashboardParams.push(`fs=${encodeURIComponent(fraudScore)}`);
  }
  if (ippure && typeof ippure.isResidential === "boolean") {
    dashboardParams.push(`res=${isResidential ? 1 : 0}`);
  }
  if (ippure && typeof ippure.isBroadcast === "boolean") {
    dashboardParams.push(`bc=${isBroadcast ? 1 : 0}`);
  }

  return {
    ip,
    countryCode,
    countryEn,
    countryZh: getCountryZh(countryCode, countryEn),
    flag: getFlagEmoji(countryCode),
    region,
    city,
    asnNum,
    asnStr: asnNum ? `AS${asnNum}` : "-",
    asnCountry,
    asnCountryZh: getCountryZh(asnCountry, asnCountry),
    asnNameRaw: (asnObj && asnObj.name) || "",
    rir,
    cidr,
    org,
    isVpn,
    isProxy,
    isTor,
    isMobile,
    isResidential,
    isDatacenter,
    isBroadcast,
    isCrawler,
    fraudScore,
    purity,
    purityInfo: getPurityLevel(purity),
    abuseInfo: getAbuseLevel(fraudScore),
    carrierType,
    asnTypeLabel,
    ipTag,
    humanPct,
    botPct,
    trafficTag,
    tiktokScore,
    socialScore,
    aiScore,
    riskFlags,
    dashboardUrl: `${DASHBOARD_BASE}?${dashboardParams.join("&")}`,
  };
}

function parseWhoisAsn(whoisJson) {
  let asName = "";
  let created = "";
  if (!whoisJson || !whoisJson.data || !Array.isArray(whoisJson.data.records)) {
    return { asName, created };
  }
  for (const rec of whoisJson.data.records) {
    if (!Array.isArray(rec)) continue;
    for (const item of rec) {
      const k = (item.key || "").toLowerCase();
      if (!asName && (k === "as-name" || k === "asname")) {
        asName = String(item.value || "").trim();
      }
      if (!created && (k === "created" || k === "regdate")) {
        created = String(item.value || "").trim().slice(0, 10);
      }
    }
  }
  return { asName, created };
}

async function main() {
  const args = parseArgs(typeof $argument === "string" ? $argument : "");
  const mod = (args.module || "overview").toLowerCase();
  const targetIp = args.ip || "";

  const ippureUrl = targetIp ? null : "https://my.ippure.com/v1/info";
  const ipguideUrl = targetIp ? `https://ip.guide/${targetIp}` : "https://ip.guide/";
  const ipqueryUrl = targetIp
    ? `https://api.ipquery.io/${targetIp}`
    : "https://api.ipquery.io/?format=json";

  const needIppure = ["overview", "scenario", "asn", "intel", "risk", "all"].includes(mod);
  const needIpguide = ["overview", "scenario", "asn", "tech", "intel", "all"].includes(mod);
  const needIpquery = ["overview", "scenario", "asn", "intel", "risk", "all"].includes(mod);

  const [ippure, ipguide, ipquery] = await Promise.all([
    needIppure && ippureUrl ? httpGetJson(ippureUrl, 4500) : Promise.resolve(null),
    needIpguide ? httpGetJson(ipguideUrl, 4500) : Promise.resolve(null),
    needIpquery ? httpGetJson(ipqueryUrl, 4500) : Promise.resolve(null),
  ]);

  if (!ippure && !ipguide && !ipquery) {
    $done({
      title: "IP 检测失败",
      content: "无法连接到检测接口，请检查当前节点连通性",
      icon: "exclamationmark.triangle.fill",
      backgroundColor: "#B91C1C",
    });
    return;
  }

  let m = buildMetrics(ippure, ipguide, ipquery, null);

  if (mod === "overview") {
    const loc = [m.countryZh, m.region, m.city].filter(Boolean).join(" · ");
    const nativeBadge = m.isBroadcast ? "🟡 广播IP" : "🟢 原生IP";
    const typeBadge = m.ipTag === "机房IP" ? "🏷 机房IP" : `🏠 ${m.ipTag}`;
    $done({
      title: `IP 纯净度 · ${m.purity} 分 (${m.purityInfo.label})`,
      content: [
        `${m.ip}  ${m.flag} ${loc}`,
        `纯净度　${renderBar(m.purity, 10)}  ${m.purity}/100`,
        `属性　　${typeBadge} · ${nativeBadge} · ${m.asnStr}`,
        `服务商　${m.org}`,
      ].join("\n"),
      icon: "checkmark.shield.fill",
      backgroundColor: m.purityInfo.color,
      url: m.dashboardUrl,
    });
    return;
  }

  if (mod === "scenario") {
    const nativeDesc = m.isBroadcast
      ? `${m.flag} ${m.countryZh} · 🟡 广播IP (${m.asnCountryZh || "异地"})`
      : `${m.flag} ${m.countryZh} · 🟢 原生IP`;
    const tt = getScenarioBadge(m.tiktokScore);
    const sm = getScenarioBadge(m.socialScore);
    const ai = getScenarioBadge(m.aiScore);
    const color =
      m.isResidential && !m.isBroadcast && m.purity >= 70
        ? "#15803D"
        : m.aiScore >= 5
        ? "#1D4ED8"
        : "#B45309";

    $done({
      title: `使用场景 · ${m.ipTag} (${m.carrierType})`,
      content: [
        `原生性　${nativeDesc}`,
        `人机比　${renderBar(m.humanPct, 10)} 人${m.humanPct}% · 机${m.botPct}% (${m.trafficTag})`,
        `场景分　TT ${m.tiktokScore}${tt.dot}${tt.label} · 社媒 ${m.socialScore}${sm.dot}${sm.label} · AI ${m.aiScore}${ai.dot}${ai.label}`,
        `服务商　${m.org}`,
      ].join("\n"),
      icon: "globe",
      backgroundColor: color,
      url: m.dashboardUrl,
    });
    return;
  }

  if (mod === "asn") {
    const [peering, routing, whois] = m.asnNum
      ? await Promise.all([
          httpGetJson(`https://www.peeringdb.com/api/net?asn=${m.asnNum}`, 4000),
          httpGetJson(
            `https://stat.ripe.net/data/routing-status/data.json?resource=AS${m.asnNum}`,
            5500
          ),
          httpGetJson(
            `https://stat.ripe.net/data/whois/data.json?resource=AS${m.asnNum}`,
            4000
          ),
        ])
      : [null, null, null];

    m = buildMetrics(ippure, ipguide, ipquery, peering);
    const { asName, created } = parseWhoisAsn(whois);
    const asnHolder =
      asName || (m.asnNameRaw ? m.asnNameRaw.split(/\s+/)[0] : "-") || "-";
    const ipv4Total =
      routing &&
      routing.data &&
      routing.data.announced_space &&
      routing.data.announced_space.v4
        ? formatNumber(routing.data.announced_space.v4.ips)
        : "-";
    const bandwidth =
      peering && peering.data && peering.data[0] && peering.data[0].info_traffic
        ? peering.data[0].info_traffic
        : "未公开";

    $done({
      title: `ASN / 运营商 · ${m.asnStr}`,
      content: [
        `归属　　${asnHolder} · ${m.asnTypeLabel}`,
        `规模　　IPv4 ${ipv4Total} · 带宽 ${bandwidth}`,
        `注册　　${created || "-"}`,
        `企业　　${m.org}`,
      ].join("\n"),
      icon: "server.rack",
      backgroundColor: "#1E293B",
      url: m.dashboardUrl,
    });
    return;
  }

  if (mod === "tech") {
    const bogon = isBogonIP(m.ip);
    const revName = toReverseDnsName(m.ip);
    const ptrRes = revName
      ? await httpGetJson(`https://dns.google/resolve?name=${revName}&type=PTR`, 3500)
      : null;
    let rdns = "-";
    if (ptrRes && Array.isArray(ptrRes.Answer) && ptrRes.Answer.length > 0) {
      rdns = String(ptrRes.Answer[0].data || "-").replace(/\.$/, "");
    }
    $done({
      title: `技术指标 · ${bogon ? "保留段" : "公网可达"}`,
      content: [
        `Bogon　 ${bogon ? "🔴 是 (私有/保留段)" : "🟢 否 (公网可达)"}`,
        `反解析　${rdns}`,
        `路由段　${m.cidr} · ${m.rir}`,
        `端口　　轻触卡片 → 进入详情页探测`,
      ].join("\n"),
      icon: "network",
      backgroundColor: bogon ? "#B91C1C" : "#0F766E",
      url: m.dashboardUrl,
    });
    return;
  }

  if (mod === "intel") {
    const rpkiRes =
      m.asnNum && m.cidr && m.cidr !== "-"
        ? await httpGetJson(
            `https://stat.ripe.net/data/rpki-validation/data.json?resource=${m.asnNum}&prefix=${encodeURIComponent(
              m.cidr
            )}`,
            4000
          )
        : null;
    const rpkiRaw = rpkiRes && rpkiRes.data ? rpkiRes.data.status : "";
    const rpkiText =
      rpkiRaw === "valid"
        ? "✅ Valid (路由合法)"
        : rpkiRaw === "invalid"
        ? "❌ Invalid (路由异常)"
        : rpkiRaw === "unknown"
        ? "🟡 Unknown (未签发)"
        : "-";

    const riskMark =
      m.riskFlags.length > 0
        ? `🔴 命中 ${m.riskFlags.join("/")}`
        : m.fraudScore >= 60
        ? "🟠 存在潜在滥用风险"
        : "🟢 未发现明显威胁";
    const honeypot =
      m.fraudScore >= 70 || m.isTor || m.isProxy
        ? "🔴 疑似黑名单"
        : m.fraudScore >= 40
        ? "🟡 低风险观察"
        : "🟢 纯净";
    const color =
      m.riskFlags.length > 0 || m.fraudScore >= 60 || rpkiRaw === "invalid"
        ? "#B91C1C"
        : m.fraudScore >= 35
        ? "#B45309"
        : "#15803D";

    $done({
      title: `IP 情报 · ${m.abuseInfo.label}`,
      content: [
        `风险标记　${riskMark}`,
        `滥用等级　${m.abuseInfo.dot} ${m.abuseInfo.label} · 蜜罐 ${honeypot}`,
        `RPKI状态　${rpkiText}`,
      ].join("\n"),
      icon: "exclamationmark.shield.fill",
      backgroundColor: color,
      url: m.dashboardUrl,
    });
    return;
  }

  if (mod === "risk") {
    const badge = (flag) => (flag ? "🔴 检测到" : "🟢 未检测");
    const hasRisk = m.isVpn || m.isProxy || m.isTor || m.isCrawler;
    $done({
      title: `风险深度检测 · ${hasRisk ? "发现风险" : "全部通过"}`,
      content: [
        `VPN　 ${badge(m.isVpn)}　｜　代理　${badge(m.isProxy)}`,
        `Tor　 ${badge(m.isTor)}　｜　爬虫　${badge(m.isCrawler)}`,
        `结论　${hasRisk ? `⚠️ 命中 ${m.riskFlags.join("、")}` : "4 项匿名网络与爬虫检测全部通过"}`,
      ].join("\n"),
      icon: "lock.shield.fill",
      backgroundColor: hasRisk ? "#B91C1C" : "#15803D",
      url: m.dashboardUrl,
    });
    return;
  }

  $done({
    title: `IP 纯净度 · ${m.purity} 分 (${m.purityInfo.label})`,
    content: `${m.ip} (${m.flag} ${m.countryZh}) · ${m.ipTag} · ${m.asnStr}\n${renderBar(m.purity, 10)} ${m.purity}/100`,
    icon: "checkmark.shield.fill",
    backgroundColor: m.purityInfo.color,
    url: m.dashboardUrl,
  });
}

main().catch((err) => {
  $done({
    title: "IP 检测异常",
    content: String((err && err.message) || err || "未知错误"),
    icon: "exclamationmark.triangle.fill",
    backgroundColor: "#B91C1C",
  });
});
