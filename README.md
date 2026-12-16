# 三角洲冰美式杯官网

## 当前状态（2026-12-16）
- Supabase 项目已建：`https://bzutenuzphwmwfradltd.supabase.co`
- `index.html` 已接 Supabase：邮箱验证码登录（无密码）、访客公开读名单、选手只能 upsert/改自己一行、管理员（`admins` 表）可改/删全部；真权限靠 RLS，前端按钮只是提示。
- `config.js` 还差 publishable key（占位 `REPLACE_WITH_PUBLISHABLE_KEY`）。从 Supabase Settings > API Keys 读 publishable key 填入；**绝不要**填 secret/service_role key 或数据库密码。
- `supabase-schema.sql` 已改成可重复运行（建表、RLS、grants、`is_admin()` RPC）。

## 还差的浏览器步骤（父代理/浏览器任务）
1. Supabase 控制台 Settings > API Keys：读 publishable key，填进 `config.js`（不要打印 secret/service_role）。
2. SQL Editor 粘贴运行 `supabase-schema.sql`，确认 Success。
3. Authentication 设置确认 Email OTP 开启；zz 用自己邮箱在官网登录一次后，在 Authentication > Users 找到 zz 的 user_id，运行 schema 末尾注释的 insert 把 zz 设为管理员（其他管理员同理）。
4. GitHub 建公开仓库 `ice-americano-cup`，推 `index.html` + `config.js`（可带 README/SQL），Settings > Pages 开启 main 分支根目录，得到 `https://zycy070111.github.io/ice-americano-cup/`。
5. 三身份实测：访客只看不能改；选手 A 只能改自己、改不了 B；管理员能改/删全部。测完删测试数据。

## 安全边界
- publishable key 可公开，受 RLS 保护；secret/service_role/数据库密码永不进前端、仓库或聊天。
- 不收集身份证、手机号；游戏ID、平台、段位足够。
- Supabase 免费项目约 1 周无活动会暂停，比赛前访问恢复。
