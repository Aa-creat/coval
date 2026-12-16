# Coval 跨端 UI/UX 设计系统规范（MD3E & WinUI 3）

Coval 的前端视觉与交互设计严格遵循各自平台的原生设计语言，消除“功能堆砌感”与原型草稿感：**Android / 平板端遵循 Material Design 3 Expressive (MD3E)**，**Windows 桌面端遵循 WinUI 3 / Fluent Design 2**（Web 应急端复用 Fluent 2 响应式布局）。

---

## 1. Android & 平板端：Material Design 3 Expressive (MD3E)

### 1.1 色彩与材质系统
- **Dynamic Color 优先**：Android 12+ 默认启用壁纸动态取色（`dynamicLightColorScheme` / `dynamicDarkColorScheme`），并定义 Coval 专属品牌种子色（Deep Indigo / Teal-Cyan 量子安全主色调）作为低版本及品牌强化回退。
- **表面层级（Surface Tonal Elevation）**：
  - 使用 `surfaceContainerLowest` → `surfaceContainerLow` → `surfaceContainer` → `surfaceContainerHigh` 替代传统阴影线条，形成清晰的视觉层次。
  - 核心状态卡片（如“已加密连接”“待确认 SAS 配对”）使用 `primaryContainer` / `tertiaryContainer` 高对比色块突出焦点。
- **语义状态色**：连接成功（Emerald）、预警/权限缺失（Amber）、错误/断连（Error Container）。

### 1.2 Expressive 形状、排版与动效
- **形状层级（Shape Scale）**：
  - 主 Hero 卡片与底部 Sheet：`28.dp` 大圆角（`ShapeDefaults.ExtraLarge`）。
  - 次级功能卡片与列表分组：`20.dp`（`Large`）。
  - 核心操作按钮（扫码配对、发送文件）：全胶囊形（`CircleShape`）或 MD3E **Split Button**（主操作 + 下拉次级选项）。
- **排版系统（Typography）**：
  - 页面主标题使用 `headlineMedium` / `displaySmall`（支持可变字重与紧凑行高），关键数据（SAS 6 位验证码、传输速率、设备名）使用等宽或醒目数字排版（`tabular-nums`）。
- **物理弹性动效（Spring Motion）**：
  - 状态切换（如连接中 → 已连接、SAS 卡片展开、Tab 切换）采用 MD3E `spring(dampingRatio = Spring.DampingRatioLowBouncy, stiffness = Spring.StiffnessMediumLow)`，提供流畅自然的触感反馈。

### 1.3 手机与平板自适应布局（Adaptive Layout）
- 基于 `WindowWidthSizeClass` 自动切换：
  - **Compact（手机竖屏）**：底部 `NavigationBar`（精简为 4 个核心一级入口：**互联 / 中转站 / 通讯 / 设置与体检**）+ 顶部 `LargeTopAppBar`（支持滚动折叠）。
  - **Medium / Expanded（平板 / 折叠屏横竖屏）**：左侧 `NavigationRail` + 双栏内容布局（如左侧设备列表与状态，右侧配对/文件/通知详情），充分利用平板大屏空间，避免元素被拉长成全宽条。

### 1.4 核心界面结构重构
1. **「互联」首页（取代旧版杂乱输入框）**：
   - **顶部 Hero 状态卡**：一目了然展示当前连接状态、对端设备名、传输通道（Wi-Fi 直连 / 蓝牙备用 / USB）、后量子加密徽章。
   - **主 CTA 按钮组**：醒目的「扫码配对」（竖屏嵌入式扫码 Sheet）+「发现附近设备」列表（点击即连，不再默认展开冗长的手动 IP 输入框，手动 IP 收纳进次级“高级连接”Sheet）。
   - **配对确认 ModalBottomSheet**：收到配对请求时自动弹出大号 6 位 SAS 数字验证码对比面板 + 拒绝/确认按钮。
2. **「中转站 & 剪贴板」**：合并日常高频的剪贴板同步与 Share Hub 暂存流，支持卡片式预览、图片缩略图、一键发送到桌面。
3. **「通讯」**：短信验证码 OTP 悬浮条、通话提醒卡片、联系人快速检索。
4. **「体检与能力」**：以可折叠步骤条展示 Tier 1 权限状态与 OEM 后台保活引导，每项缺失权限提供直达系统设置的单行引导卡。

---

## 2. Windows 桌面端：WinUI 3 / Fluent Design 2

`apps/shared-ui` 作为 Tauri v2 桌面端界面，必须从“通用暗色网页”升级为原生级 **WinUI 3 / Fluent 2** 体验。

### 2.1 Fluent 2 材质与色彩 Token
- **窗口背景与材质**：
  - 集成 Tauri v2 原生 Mica / Acrylic 窗口材质（Windows 11 启用 Mica Alt，Windows 10 回退至纯色层次），前端 `body` 背景透明或映射 Fluent `LayerFillColorDefault`。
  - **自适应亮/暗主题**：默认跟随系统 `prefers-color-scheme`，支持手动切换 Light / Dark。
- **表面与描边规范**：
  - 卡片背景：`CardBackgroundFillColorDefault`（半透明白/深灰叠加），配合 `1px solid CardStrokeColorDefault` 细边框与 Fluent `8px` 标准圆角（容器 `8px`，按钮/输入框 `4px`，弹窗 `12px`）。
  - 字体栈：优先 `"Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI", sans-serif`，数字与指纹启用 `font-variant-numeric: tabular-nums`。

### 2.2 Fluent 布局与导航架构
- **自定义标题栏（Custom TitleBar）**：32px/40px 高度，左侧展示 Coval 图标与连接状态胶囊，右侧保留原生最小化/最大化/关闭按钮区域（`data-tauri-drag-region`）。
- **Fluent `NavigationView` 左侧栏**：
  - 支持展开/收起（240px / 48px），选中项左侧带有标志性的 **3px Accent Pill 指示条**。
  - 一级导航分组：
    - 主区：**互联总览**、**手机文件 (`P:\`)**、**中转站与剪贴板**、**通知与通讯**
    - 底部固定区：**能力矩阵 (Tier 1/2)**、**设置与网络诊断**
- **顶部 `InfoBar` 横幅**：当检测到 Windows 防火墙拦截风险、未连接或存在待确认 SAS 配对时，展示标准 Fluent `InfoBar`（带状态图标与单行修复按钮）。

### 2.3 核心组件升级清单
1. **互联总览页（双栏 Bento 布局）**：
   - 左栏：设备连接状态卡 + 附近发现的 Android 设备列表（支持一键连接）+ 手动 IP 折叠面板（`Expander`）。
   - 右栏：高清二维码配对卡片（展示筛选后的真实局域网 IP 与端口，支持多网卡切换下拉框）+ 本机后量子指纹摘要。
2. **SAS 配对弹窗（Fluent `ContentDialog`）**：居中模态框，高对比度展示 6 位 SAS 验证码、对端设备信息与指纹校验状态。
3. **手机文件页（类资源管理器体验）**：面包屑导航栏 + 工具栏（新建文件夹、上传、刷新、切换 `P:\` 盘符挂载）+ 带文件图标/大小/修改时间的列表视图。
4. **通知与通讯页**：右侧分栏消息流，支持通知内联回复框与 OTP 一键复制反馈。

---

## 3. 设计交付与代码落地原则
1. **无占位符与空状态规范**：每个列表（设备、文件、通知、剪贴板、短信）在空状态下必须提供清晰的图标、说明文案和下一步操作引导（Empty State）。
2. **微交互与可访问性**：所有交互控件具备清晰的 Hover/Pressed/Focus-visible 状态、键盘导航支持以及 `aria-label` / `contentDescription`。
3. **测试约束保留**：重构 UI 时必须保留并更新 `shared-ui` Vitest（`data-testid`）和 Android Compose UI 测试标签（`testTag`），确保自动化回归验证通过。
