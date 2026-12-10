# Stash 第三方服务 · IP 纯净度与风险深度检测

专为手机版 **Stash (iOS 3.2+)** 打造的「第三方服务」覆写模块（`collapsed: true`），完整覆盖 6 大 IP 评估维度，支持**长按任意代理节点单独检测**，点击磁贴可直接打开完整可视化深色详情页。

## 导入链接

- **覆写直链（推荐在 Stash「覆写 → 从 URL 导入」中粘贴）：**
  ```text
  https://raw.githubusercontent.com/zhang0022/stash-ip-service/main/ip-purity-service.stoverride
  ```
- **iPhone 一键安装链接（Safari 打开自动唤起 Stash）：**
  ```text
  https://link.stash.ws/install-override/raw.githubusercontent.com/zhang0022/stash-ip-service/main/ip-purity-service.stoverride
  ```
- **可视化详情页（点击任意磁贴自动带入当前节点 IP）：**
  ```text
  https://zhang0022.github.io/stash-ip-service/
  ```
- *(可选) 首页直接展示磁贴版：*
  ```text
  https://raw.githubusercontent.com/zhang0022/stash-ip-service/main/ip-purity-home.stoverride
  ```

## 包含模块

1. **IP 纯净度概览**：IP 地址、归属地、服务商、0-100 纯净度评分与评级、原生/广播与住宅/机房标签
2. **使用场景 / 类型**：IP 原生性（标注广播归属国）、住宅/机房标记、运营商类型、人机流量比例、TikTok / 社媒运营 / AI 应用评分
3. **ASN / 运营商**：ASN 编号、ASN 归属、ASN 自报类型、ASN IPv4 总量、PeeringDB 预估带宽、ASN 注册日期、企业信息
4. **技术指标**：Bogon/公网可达性、反向 DNS (PTR)、路由前缀 CIDR / RIR、开放端口探测入口
5. **IP 情报 (威胁指标)**：风险标记、滥用等级、HTTP 蜜罐/黑名单评估、RIPE NCC 官方 RPKI 验证状态
6. **风险深度检测**：VPN、代理 (Proxy)、Tor、爬虫/机器人 4 项深度检测

## 使用方法（手机版 Stash）

1. 打开 Stash → **配置** → **覆写** → 点击右上角 **`+`** → **从 URL 下载**，粘贴上面的 `.stoverride` 链接并启用。
2. 切到节点列表，**长按任意代理节点 → 代理信息**（或进入「可用性 / 第三方服务」），即可查看该节点的 6 个实时检测模块。
3. **点击任意检测卡片**，即可跳转至完整可视化报告页面查看详细图表与端口探测。
