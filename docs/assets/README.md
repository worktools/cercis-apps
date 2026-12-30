# Cercis Apps Brand & Icon Assets

本目录维护 `cercis-apps`（Rust + Calcit 版）的矢量 Logo 源文件与多尺寸导出图标，供文档、Web 控制台、浏览器 Favicon、容器头像及社交分享图直接复用。

## 配色规范（Cercis 家族亮色规范）

| 角色 | Hex | 说明 |
| --- | --- | --- |
| Cercis Coral Red（亮暖红） | `#F44E5C` | 后层疾风 C 与主强调色 |
| Calcit Blue（浅靛蓝） | `#7B8CFF` | 前层宽弧 C 与技术主色（黑白底均清晰） |
| AI Star Gold（星芒金） | `#FACC15` | 右上四角星芒 |
| Dark Badge Surface | `#18122B` | 深色应用图标底色 |

## 文件清单

### 矢量源文件（SVG）

- [`./logo.svg`](./logo.svg) — 透明背景主标志（K3 错落韵律双 `C` + 星芒，双侧严格对称镂空）
- [`./icons/favicon.svg`](./icons/favicon.svg) — 小尺寸优化版（星芒略放大，适合 16px/32px 浏览器标签栏）
- [`./icons/app-icon-light.svg`](./icons/app-icon-light.svg) — 浅色圆角方形应用徽章
- [`./icons/app-icon-dark.svg`](./icons/app-icon-dark.svg) — 深色圆角方形应用徽章（`#18122B` 底）

### 导出位图（PNG / ICO）

| 用途 | 文件 | 尺寸 |
| --- | --- | --- |
| 透明 Logo（文档 / 幻灯片 / 封面） | `icons/logo-{128,256,512,1024}.png` | 128, 256, 512, 1024 px |
| 浏览器 Favicon & PWA | `icons/favicon-{16,32,48,64,128,180,192,512}.png` | 16 – 512 px |
| 传统多尺寸 Favicon | `icons/favicon.ico` | 16 / 32 / 48 px 合集 |
| 浅色应用图标（头像 / 桌面） | `icons/app-icon-light-{256,512,1024}.png` | 256, 512, 1024 px |
| 深色应用图标（头像 / 容器） | `icons/app-icon-dark-{256,512,1024}.png` | 256, 512, 1024 px |
| GitHub 仓库分享图（英文） | `social-preview.png` | 1280 × 640 px |

## 重新导出

修改 SVG 源文件后，运行脚本即可一键重新导出全部尺寸并同步至 `web/`：

```bash
bash scripts/export-icons.sh
```
