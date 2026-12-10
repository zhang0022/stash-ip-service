# Stash IP 纯净度与风险深度检测

一款面向手机版 **Stash (iOS)** 的 IP 质量检测覆写模块，支持 **首页磁贴展示** 与 **第三方服务 / 长按节点单测** 两种模式，点击任意卡片还可跳转完整深色可视化详情页。

## 快速导入

在 Stash 中进入 **配置 → 覆写 → 右上角 `+` → 从 URL 下载**，按需任选其一导入并启用：

### 1. 首页磁贴版（直接在首页展示 6 大模块）
```text
https://zhang0022.github.io/stash-ip-service/ip-purity-home.stoverride
```

### 2. 第三方服务折叠版（收纳在第三方服务 / 长按代理节点详情）
```text
https://zhang0022.github.io/stash-ip-service/ip-purity-service.stoverride
```

### 3. 在线可视化详情页
https://zhang0022.github.io/stash-ip-service/

> 在 Stash 中轻触任意检测卡片，会自动带入当前节点出口 IP 并打开完整报告页。

## 功能模块

| 模块 | 检测内容 |
| --- | --- |
| **IP 纯净度概览** | 出口 IP、归属地、0–100 纯净度评分与进度条、住宅/机房与原生/广播属性 |
| **使用场景 / 类型** | 原生性（自动标注广播归属国）、运营商类型、人机流量比例、TikTok / 社媒 / AI 评分 |
| **ASN / 运营商** | ASN 编号、归属与自报类型、IPv4 总量、PeeringDB 预估带宽、注册日期、企业信息 |
| **技术指标** | Bogon 公网可达性、反向 DNS（PTR）、路由前缀与 RIR、网页端常见端口探测 |
| **IP 情报（威胁指标）** | 风险标记、滥用等级、HTTP 蜜罐/黑名单评估、RIPE NCC 官方 RPKI 校验 |
| **风险深度检测** | VPN、代理（Proxy）、Tor、爬虫/机器人 4 项深度风险识别 |

## 数据来源

全部使用免 Key 公共接口，开箱即用：
- `my.ippure.com` · `ip.guide` · `api.ipquery.io`
- `RIPEstat`（RPKI / WHOIS / Routing）· `PeeringDB` · `Google DoH`
