// Clash Verge Rev / Mihomo 全局扩展脚本：将指定校内/内网流量分流至 Docker 容器内的 aTrust 代理。
// 用法：在 Clash Verge Rev 的「订阅 -> 全局扩展脚本」中粘贴本文件并重载配置。
// 注意：如果你原本已有全局扩展脚本，请只把下方 school* 相关逻辑合并到你现有的 main() 中。

const USER_CONFIG = {
  // 与 docker-compose.yml 中的 SOCKS5_PORT 保持一致
  socksHost: "127.0.0.1",
  socksPort: 1080,

  // 节点与策略组名称
  proxyName: "CampusVPN-Docker",
  groupName: "校园VPN",

  // 必须保持 DIRECT 的域名：VPN 登录门户、统一身份认证、本地回调域名
  // 如果它们被转发进 VPN 隧道，会导致重新登录时出现死循环
  directDomains: [
    "vpn.shanghaitech.edu.cn",
    "ids.shanghaitech.edu.cn",
    "localhost.sangfor.com.cn"
  ],

  // 需要走容器 VPN 的内网网段（按你所在学校/单位实际网段修改，避免与公司内网重叠）
  vpnCidrs: [
    "10.15.0.0/16"
  ],

  // 需要走容器 VPN 的域名后缀（按你所在学校/单位实际域名修改）
  vpnDomainSuffixes: [
    "sist.local",
    "sist.home.arpa",
    "shanghaitech.edu.cn"
  ]
};

function main(config) {
  const {
    socksHost,
    socksPort,
    proxyName,
    groupName,
    directDomains,
    vpnCidrs,
    vpnDomainSuffixes
  } = USER_CONFIG;

  const campusProxy = {
    name: proxyName,
    type: "socks5",
    server: socksHost,
    port: socksPort,
    udp: true
  };

  // 可在 Clash Verge 代理页一键在「容器 VPN」与「DIRECT」之间切换
  const campusGroup = {
    name: groupName,
    type: "select",
    proxies: [proxyName, "DIRECT"]
  };

  // 确保本地回调域名不做 Fake-IP 改写
  const dns = config.dns || {};
  const filterMode = dns["fake-ip-filter-mode"] || "blacklist";
  const oldFilters = dns["fake-ip-filter"] || [];
  const callbackDomain = "localhost.sangfor.com.cn";

  if (filterMode === "blacklist") {
    dns["fake-ip-filter"] = [...new Set([...oldFilters, callbackDomain])];
  } else if (filterMode === "rule") {
    const callbackRule = `DOMAIN,${callbackDomain},real-ip`;
    dns["fake-ip-filter"] = [
      callbackRule,
      ...oldFilters.filter(rule => rule !== callbackRule)
    ];
  }
  config.dns = dns;

  // 幂等注入代理节点与策略组
  config.proxies = [
    ...(config.proxies || []).filter(p => p && p.name !== campusProxy.name),
    campusProxy
  ];
  config["proxy-groups"] = [
    campusGroup,
    ...(config["proxy-groups"] || []).filter(g => g && g.name !== campusGroup.name)
  ];

  // 注意顺序：登录门户与回调 DIRECT 必须排在泛域名规则之前
  const directRules = directDomains.map(d => `DOMAIN,${d},DIRECT`);
  const cidrRules = vpnCidrs.map(cidr => `IP-CIDR,${cidr},${groupName},no-resolve`);
  const domainRules = vpnDomainSuffixes.map(suffix => `DOMAIN-SUFFIX,${suffix},${groupName}`);
  const prependRules = [...directRules, ...cidrRules, ...domainRules];

  config.rules = [
    ...prependRules,
    ...(config.rules || []).filter(rule => !prependRules.includes(rule))
  ];

  return config;
}
