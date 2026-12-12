"""内置分流目录：不属于用户名单、但按产品决策固定处理的域名组。

和 ``defaults.py`` 的区别：那里的列表只在安装时写进 cfg.toml，之后归用户所有；
这里的域名组由代码决定，用户想改变行为只能用开关（``routing.steam_direct``），
已经装好的配置不需要改文件就生效。

Steam（2026-12-12 用户要求「steam 走国内」）
--------------------------------------------
国内直连 Steam 的下载和商店都很快（CDN 在国内），但从国内直连社区通常打不开。
所以按域名拆成两组：

  * ``STEAM_DIRECT``：商店、下载、内容 CDN、游戏服务器列表。
  * ``STEAM_PROXY``：社区、聊天、社区图片、Steam 直播。

路由和 DNS 必须成对处理：只把路由改成直连、DNS 还走国外，会拿到国外 CDN 的 IP，
下载反而更慢。``generate._dns`` 里对这两组分别指定 dns-direct / dns-proxy。

域名取自 Valve 的公开域名和社区常用列表；只写确定属于这一类的后缀，不使用
``akamaihd.net``、``akamaized.net`` 这种过宽的父域，避免把无关站点带走。
"""

from __future__ import annotations

# 商店 + 下载 + 内容 CDN + 游戏服务器列表：走国内直连
STEAM_DIRECT = (
    "steampowered.com",          # 商店、结算、API、帮助
    "steamstatic.com",           # 商店静态资源；社区图片在 community.akamai.steamstatic.com
    "steamcontent.com",          # 游戏下载（国内 CDN）
    "steamgames.com",            # 游戏内容
    "steamserver.net",           # 服务器浏览 / 匹配
    "valvesoftware.com",         # Valve 官方
    "valve.net",
    "steamdeck.com",
    "steamchina.com",            # 蒸汽平台
    "s.team",                    # Valve 短链接
    "steamcdn-a.akamaihd.net",   # 老式下载 CDN
    "steamstatic-a.akamaihd.net",  # 商店 / 客户端静态资源 CDN
    "steamstore-a.akamaihd.net", # 商店静态资源
    "steamvideo-a.akamaihd.net", # 视频
    "steampipe.akamaized.net",   # 内容分发的另一种 CDN 域名
)

# 社区 + 聊天 + 社区图片 + 直播：走代理（国内直连通常打不开）
STEAM_PROXY = (
    "steamcommunity.com",
    "steamcommunity-a.akamaihd.net",   # 社区静态资源
    "steamusercontent.com",            # 社区图片 / 创意工坊图片
    "steamusercontent-a.akamaihd.net",
    "community.akamai.steamstatic.com",  # 社区图片（父域在 STEAM_DIRECT，需要先命中这里）
    "steam-chat.com",                  # 好友聊天
    "steam.tv",                        # 直播
)
