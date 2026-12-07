# Changelog

Forensics++ follows semantic versioning where practical. This file records user-visible changes and release engineering milestones.

## [1.0.4] — 2026-12-07

See the [release notes](docs/releases/v1.0.4.md) and [local validation record](docs/releases/v1.0.4-audit.md).

- Workspace tabs and scroll positions resume after reload. Tabs remain available when tools are released from memory. JSON and Regex resume the last reviewed result for the same input.
- Find a tool by pasting a filename, file path, or workbench link into Home search, the sidebar, or the keyboard picker. Shared formats show multiple matching tools.
- Review multi-file imports in Evidence Inbox before opening an individual file. A complete SQLite group opens together, and active batch tools still accept their full input selection.
- Open a folder from Home or drag it onto the workbench. Review the local files by relative path, preserve those paths in evidence exports, and cancel a directory scan or retry unreadable entries.
- In the case report, find original files by path or hash and filter the Evidence Register by verification status. Jump between a source row and its report item. Note edits preserve verification for the same registered source files.

- Jump through the full JSON path list and export all filtered rows or the current page. Field details can copy paths and download exact JSON values. JSONL roots can copy the original records.

- Browse and jump through the full regular expression match list. Copy or export all filtered matches or the current page in a cancellable worker task.

- Timeline reads Apache and Nginx access-log timestamps and legacy Syslog. Set the missing Syslog year per file or for the session and retain it with the source time zone in exports. Jump directly to an event page and start from its first result when paging.
- SQLite table browsing and local, visual, and online query results support direct page jumps. Find a query column by name and retain its horizontal position while changing pages.
- In SQLite, find visible columns with keyboard navigation and apply bulk changes to matching columns. Large column lists render 32 choices per page while searches cover every column.
- SQLite labels page-only clipboard copies separately from filtered or whole-table CSV exports. Table CSV preparation shows progress, supports cancellation without a partial download, and reports the 50,000-row cap when reached.
- Windows artifact analysis keeps the displayed and saved results while reading a replacement. Retry a read failure directly, or cancel the worker and continue reviewing the previous file. Disk, firmware, memory, and bulk scans identify both the cancelled file and the result still available.
- Windows record details can page through all bytes in the source range and jump to a decimal or hexadecimal file offset. Reopen the matching source by SHA-256 after a reload and resume from the same record, filters, and result page.

- The Evidence Inbox gives each acquisition a session number, preserves batches, and filters by source and tool history. Download the original bytes or export the filtered metadata inventory. Small-file SHA-256 checks reuse the browser digest engine.
- JWT inspection keeps the original compact token and decoded JSON intact, adds searchable token pages and live UTC claim times, and scopes signature results to the current token and key. Saving token input is opt-in.
- SQL dump analysis keeps schema-qualified tables separate, counts VALUES tuples, and adds paged row browsing, a field inspector and filtered exports. File import decodes in a cancellable worker and preserves the previous result during replacement. Return to the active table and its row and column filters after switching tools or reloading. On narrow screens, jump from rows back to the table directory.
- Import checksum manifests in the file hash tool and review mismatches, missing files and ambiguous paths separately. Calculate batches with one worker and keep supported digests when a file exceeds the SM3 limit.
- Clock details puts reference sources below the site estimate, with search by provider, time standard, or address and copyable NTP hosts. Open the National Time Service Center’s official time bulletin or the Hong Kong Observatory’s UTC+08:00 clock, copy domestic public NTP alternatives, or compare the Paris Observatory’s clock directly in the browser. The directory also lists Macao, Singapore, Fudan University, Taiwan’s time and frequency standards laboratory, Korea’s KRISS, and the Amazon Time Sync Service.
- Batch-scan up to 25 files from Binary Analysis with one YARA-X rule compilation. Inspect individual matches and export each file's scan coverage and status.
- The offline homepage defers loading the packaged YARA and HEIC engines until needed. The YARA worker includes one copy of its WASM module.
- File Analysis recognizes nanosecond PCAP and embedded PCAPNG, counts complete packet records, and preserves available bytes when the final record or block is truncated.
- PCAPNG extraction keeps sections with different byte orders together and checks the declared section lengths.
- Filter the full capture index by frame range and UTC time. Export a page or all matching frames as CSV, with progress and cancellation.
- Browse PCAP conversations and TCP streams by page or keyboard. Return from a TCP stream to the same row and scroll position.
- Compare JSON input and output side by side in wide windows. JSON and the codec share Ctrl/⌘+Enter processing and consistent copy and download controls.

## [1.0.3] — 2026-12-03

- Browse SQLite rows field by field, jump to a column by name, and inspect wide query results without dragging across the table.
- Read disk partitions and memory candidates field by field on narrow screens. CyberChef uses the shared recipe picker.
- Updated the bundled CyberChef to the official v11.6.0 release and verified the upstream archive checksum.
- Quick Decode shows ranked candidates in a full-width, paginated list with direct copy and apply-to-input actions.
- Expanded the codec catalog, added candidate search and Unicode character inspection, and enabled raw byte import and export.
- Home can run text decoding, JSON processing and hidden-character inspection directly. Quick Decode distinguishes readable input and uncertain candidates. Text inspection supports category filters, paging through every occurrence and jumping to a match by number.
- Settings keeps the same viewport-aware height as users switch tabs.
- Updated the terms and privacy notice to cover local workspace storage, exported copies, and verification of ranked or recovered results.

- Update IP lookup with a pinned IPv6 dataset and add validated lookup downloads, column controls and preserved export values.
- Page and filter capture records, follow endpoints to packets, and inspect DNS, HTTP, TLS and TCP streams with source links.
- Inspect Android APK containers, signing, component exposure and permission declarations, with consistent exports and safer draft restoration.
- Use same-origin time samples for the hosted clock and the computer clock in the offline edition.

## [1.0.2] — 2026-11-10

- Open the complete offline package directly from `index.html`. The bundle includes self-contained workers, WASM resources and bundled lookup data.

## [1.0.1] — 2026-11-10

- Recover PNG width/height with original IHDR CRC and bounded IDAT scanline validation, including packed samples and Adam7; preserve uncertain candidates and original evidence.
- Present localized findings and errors with consistent severity; connect previously hidden image findings and reorganize the image overview around evidence and next actions.
- Move OpenCC Chinese conversion into its own sidebar workspace, bringing the current visible catalog to 36.
- Prevent automatic image scans from aborting explicit repair; retain resources referenced by cached pages and document HTML freshness policy.
- Ship a new complete offline package, leaving v1.0.0 release bytes unchanged.

## [1.0.0] - 2026-11-10

### Added
- 完整离线构建：JS、CSS、WASM、CyberChef、OpenCC 和 IP/手机号/行政区划数据全部随包提供；首次打开无需下载。
- 简繁转换：OpenCC 词组转换、标准/台湾/香港字形、台湾地区用词双向转换、UTF-8 文本导入、复制、TXT 下载与 Ctrl/⌘+Enter 快捷键。
- HEIC/HEIF 本地预览解码兜底、PNG 预览导出；EXIF 始终来自原始文件。
- 本地 Python 标准库启动器、Windows/macOS 启动脚本、离线清单、完整依赖许可证、查询数据来源和 HEIC 对应源码。
- 离线校验与真实浏览器外网阻断测试；发布 ZIP 保留可执行权限并附 SHA-256。

### Fixed
- 图片概览优先显示拍摄时间、设备、GPS、镜头、软件等已提取信息；完整 EXIF 默认展开，有内容字段优先，空字段可选显示，可继续加载超过 100 项的结果。
- 原始 EXIF 日期保留原文，避免无时区的拍摄时间被显示成 UTC 时间。
- HEIF 按完整 ISO BMFF box 边界判断文件结尾，修复正常 meta/mdat 被误判为尾部数据；支持嵌套 ispe、64 位 box 长度和截断边界检查。
- 离线查询从随包数据读取，取消远程回退；构建及收尾均忽略 CDN 环境变量，缺失输入直接失败。
- 离线版显示本机时钟，不把本机静态服务器时间当成远程校时结果。
- 更新 Vite 6.4.6、Vitest 4.1.12，依赖审计 0 项漏洞。

### Verification
- 35 个可见工具、桌面/手机 70 项可用性检查；94 个测试文件、501 项测试通过。
- 空状态 35、已填充状态 14、文件加载流程 9、专项检查 12，布局审计全部通过。
- 全新缓存与外网阻断：三类归属地、OpenCC、哈希 Worker、SQLite WASM、CyberChef、iPhone HEIC 均通过，无远程请求。
- 详细范围和限制见 [1.0 体检记录](docs/releases/v1.0.0-audit.md)。

## [1.0.0-rc.1] - 2026-10-13

> Final release candidate before 1.0. 最后一个候选版本，集中修复真实浏览器执行、路由、查询生命周期和离线分发。

### Fixed
- 修复 CyberChef 深链接页相对路径错误和离线文档回退误显示 Forensics++ 的问题；更新为官方发布 v11.5.0，并核验上游资源 SHA-256。
- 修复哈希等 Worker 因 `sm-crypto` 根入口初始化 SM2、动态加载 Node `crypto` 而无法启动的问题；改为直接导入 SM3 摘要模块。
- 完成 bcrypt 浏览器 crypto 兼容层，使用 Web Crypto 安全随机源，按 65,536 字节分块；随机源不可用时明确报错。
- 修复没有 SEO 专用 slug 的工具地址刷新后进入 404 的问题，所有可见工具与历史合并别名均可解析。
- 查询工具在清空、编辑、切换类型或离开时终止旧 Worker；切换语言保留进行中的查询，结果与报告沿用该次查询的语言。
- 超过 5,000 条的查询明确要求拆分批次，避免静默截断；重新执行时清除过时的当前报告快照。
- 深链接页面正确注册根目录 Service Worker；安装时预缓存入口 JS、模块预加载和 CSS，首次安装后外壳可离线启动。
- CacheStorage 不可用或写入超限时保留成功的网络响应；离线缓存不可用时返回可处理的错误。
- 缓存指纹纳入 HTML 内容与 WASM 文件名，修复内联构建或仅元数据变化时复用旧缓存的问题。

### Changed
- 设置页重整卡片、文字层级、外观预览和手机导航，开源依赖显示用途、版本及许可证。
- 静态数据包增加“本地化”按钮、下载进度、取消及失败重试；完整下载并保存后才能显示“已本地化”，后续查询复用同一浏览器缓存。
- 使用条款更新为 2026-10-13-v4，补充本地保存、下载、清理边界、静态查询结果及 CyberChef 网络操作说明。
- 首页支持自动建议与手动选择目标工具，新增 JWT/HTTP 线索转交；修复时间戳被误当卡号、普通导航覆盖已有输入的问题，空输入不再执行。
- 首页输入转交改为内存队列，兼容旧草稿并处理浏览器存储被禁用的情况；手动文本哈希和已有摘要核验分别进入对应模式。
- 归属地结果增加每页 100 条、跨页搜索、规则状态筛选与空筛选恢复；导出仍包含完整批次。
- 首页和侧栏统一双语搜索，支持工具 ID、算法关键词与合并别名。
- 补齐全部非首页工具的帮助，新增 URL、时间戳和正则示例；空历史显示“建议工具”，首页恢复语义化主标题。
- SM3 导入收窄同时减少多个 Worker 的打包代码；查询 Worker 按需创建，空页面不再提前占用 Worker。
- 时间检查增加 10 秒超时、单调时钟 RTT、缓存响应及本机时钟跳变检查；界面明确显示“服务器时间估计”。
- 更新 `source-map-js`；移除存在未修复 `braces` 依赖链的单文件插件，使用项目内仅处理固定 HTML 入口的内联打包插件；Worker 与 HTML 同目录，发布检查阻止未解析的 Vite 预加载占位符。
- JWT 输入、Header 与 Payload 编辑区补齐可访问名称。
- Chrome 回归依赖纳入锁文件，支持 `CHROME_PATH` 与标准 macOS/Linux 路径；审计工具清单与法律确认版本从当前配置读取。
- 分别生成 web / standalone 发布包，拒绝版本或构建类型不匹配的打包；保存已有发布包与校验记录。
- 更新 README、发布指南和版本元数据；明确内联包的 Worker 分析需要本地 HTTP 服务。

### Verification
- 验证记录见 [RC.1 Release Notes](docs/releases/v1.0.0-rc.1.md)。

## [1.0.0-beta.7] - 2026-09-26

> Local Intelligence Workbench pre-release. 焦点：浏览器本地归属地查询、身份/卡号规则核验、按需静态数据包、时间偏差告警与工作台式主页。

### Added
- **统一归属地与规则核验工作台**：支持 IP、手机号、中国大陆身份证号和银行卡号的单条/批量查询、自动类型识别、CSV 导出与 JSON 复制。
- **按需离线数据包**：IP 使用固定版本 ip2region IPv4 XDB，手机号使用固定版本社区 `phone.dat`，身份证行政区划使用带历史记录的 GB/T 2260 数据；首次使用对应类型时下载，随后由 Cache Storage 离线复用。
- **身份证核验**：支持 18 位 GB 11643 校验位、出生日期、顺序码、性别与历史行政区划；兼容 15 位旧号码并换算 18 位表示。
- **银行卡核验**：本地 BIN 发卡行/卡种识别、卡组织与长度判断、Luhn 辅助检查，并明确不把 BIN 误报为开户支行或持卡人位置。
- **时间完整性提示**：顶栏显示服务器校准时间；点击后与计算机时钟比较，偏差超过两秒时提醒。
- **查询结果报告封装**：归属地与规则核验结果发布为结构化 `AnalysisEnvelope`，可加入案件报告；规则有效与静态库命中状态分开记录。

### Changed
- 首页重做为线索启动台：可直接粘贴 IP、手机号、身份证号、银行卡号、URL、哈希、时间戳、JSON 或日志，并自动进入合适工具。
- 图片工作台在载入新图片后自动执行常见隐藏信息分析，并将手动入口明确为“一键还原常见隐写”。
- 设置默认打开“关于项目”，显示版本与构建 Hash，并提供项目网站、DigiForensics、源码仓库和条款入口；移除重复的首次使用引导。
- 重整法律说明页，更新本地存储与外部数据服务说明，并修复目录到各条款章节的定位。
- 顶栏显示服务器校准时间；点击后比较计算机时钟，偏差超过两秒时提醒。
- 更新 `sm-crypto`、`pdfjs-dist` 及受影响的传递依赖，发布前生产依赖审计恢复为 0 个已知漏洞。
- 版本升级为 `1.0.0-beta.7`，发布/更新日期统一为 2026-09-26。

### Fixed
- 修复工作台输入在 React StrictMode 开发环境跳转到查询工具后丢失的问题。
- 修复在线 Pretty URL 工具页点击左上角品牌标识无法返回主页的问题；清空工作区后的返回路径也统一交由路由适配器处理。
- 修复 Luhn 规则通过但 BIN 静态库未命中时被错误显示为“规则未通过”的问题。
- 修复查询数据写入浏览器缓存失败时导致查询中断的问题。

### Accuracy notes
- IP 与手机号归属地是静态网段/号段推断，不代表实时设备或人员位置；手机号携号转网后运营商可能变化。
- 浏览器安全模型禁止网页修改操作系统时间，因此“一键校时”实现为检测、告警与重新校验，而不是修改系统时钟。

### Verification
- `check:headers`、`typecheck`、生产构建、发布产物校验（201 文件 / 55.6 MiB）与 SEO lint 全部通过。
- `vitest`：85 个测试文件、443 个用例全部通过；生产依赖审计为 0 个已知漏洞。

## [1.0.0-beta.6] - 2026-09-13

> Web Delivery hardening release. 焦点：能力真实性审计（移除无法佐证的取证宣称）、图片/ JWT 分析器重写、静态可索引路由层与预览环境隔离。

### Added
- **图片格式层取证**：`features/image` 新增 GIF/BMP/JPEG/WebP/TIFF/HEIF 结构解析模型（`GifFrame`/`GifStructure`/`JpegMarker`/`JpegStructure`/`WebpChunk`/`WebpStructure`/`BmpStructure`/`TiffEntry`/`TiffStructure`/`HeifStructure`/`ImageFormatLayer`/`ImageFinding`），图片工作台可逐格式展示容器结构与风险层。
- **预览环境隔离**：`VITE_PREVIEW=1` 构建开关 —— 所有页面注入 `noindex,nofollow,noarchive`、`robots.txt Disallow: /`、预览专属 sitemap 主机，并在顶栏显示含版本/提交哈希/分支的 Preview 横幅；构建期身份（commit hash + branch）经 `vite.config.ts` 的 `define` 注入运行时，修复此前横幅静默不显示的问题。
- **静态可索引路由层 + SPA 404**：为每个可索引工具生成 `dist/tools/<slug>/index.html`（克隆 SPA 外壳并注入路由级 meta），未知路由渲染 `NotFound` 组件（`routeUnknown`）；`core/routeAdapter` 统一封装预览判定与 `toolToShareUrl` 可分享本地化链接。
- **JWT 旧式 PEM 兼容**：分析器自动将 PKCS#1（RSA）/ SEC1（EC）私钥转换为 PKCS#8，兼容 OpenSSL 默认导出的遗留格式；紧凑与美化（pretty-printed）JWT 头均可解析。
- **SEO lint 门禁**：`lint:seo` 校验生成的静态页不含营销话术；`scripts/smoke-prod.mjs` / `scripts/smoke-standalone.mjs` 真 Chrome 冒烟脚本。
- **新测试**：`image-format-layers`、`route-adapter`、`capability-contract`、`jwt`（扩充）、`seo-contract`（扩充）。

### Changed
- **JWT 分析器重写**：算法/密钥处理与签名验证路径重构（移除了原先导出的 `jwtCveReferences` / `stripJwtSignature`，改为内部化处理）。
- **能力真实性审计（2026-09-09）**：逐一核对每个用户可见能力是否可追溯到真实代码 + 测试，修正过度/不足宣称：
  - SQLite 移除空的 `timeline` 能力（envelope 时间线为空）。
  - Registry 仅支持 hive 文件，移除 `.reg` 文本导出入口（`.reg` 非 hive）。
  - Firmware 仅检测 squashfs/ubi，移除 `cramfs` 检测宣称。
  - Windows Artifacts 移除「设备线索」（TrackerDataBlock 未解析）。
  - 修正双品牌 `Forensics++ ForensicsPP` 顶栏、语言切换标签 `中文介绍`→`中文`、「Works offline」收敛为仅应用外壳（服务 worker 仅预缓存外壳，非懒加载工具块）。
- **UX 审计（2026-09-01）一致性补齐**：`baseconvert` 补回「载入示例」按钮（P1 已修复）；样例加载器与 Help 抽屉覆盖更均匀。

### Fixed
- 修复 Preview 横幅因缺少构建期 `VITE_PREVIEW` 注入而从不显示的问题。
- 修复 `baseconvert` 缺「载入示例」按钮（与其他转换类工具体验不一致）。

### Verification
- 发布门禁全绿：`check:headers`（337 文件）、`typecheck`、`i18n:check`、`vite build` + `finalize-dist` + `build-seo-pages` + `verify:dist`（197 文件 / 55.5 MiB）+ `lint:seo`，`vitest` **82 文件 / 463 用例通过**。
- 发版前仍应在完整依赖环境执行 `npm ci && npm run verify`，并将 `src/config/app.ts` 的 `appReleaseDate` 更新为本版发布日期以重置「过旧版本」提示。
- **已修复（能力审计待办）**：`sqlite-wal-recovery` 不再生成独立静态页（`build-seo-pages.mjs` 仅输出 canonical slug 页）；其 URL 仍经 SPA 运行时 `routeAdapter` 解析到 `sqlite` 工作台，canonical `<link>` 指向 `sqlite-forensics`，消除重复内容 SEO 风险。

## [1.0.0-beta.5] - 2026-08-27

### Added
- 新增版本过旧提示横幅：版本发布日期超过 90 天时自动提示，可一键跳转 GitHub Releases 下载新版；关闭状态仅对当前会话生效（刷新后重新提示），切换工具不会复活。过期判定完全由代码计算（发布日期 + 90 天 vs 当前日期），发版只需维护 `appReleaseDate` 一个常量。
- APK v1 (JAR) 签名校验补齐 per-section `.SF` digest 比对：此前仅校验 whole-manifest digest，MANIFEST.MF 中被篡改的条目可绕过校验；现在逐段比对，被篡改条目直接报 mismatch，并支持 per-section 全覆盖视为 fully attested。
- Carver 新增格式支持：TIFF/MP4/Ogg/PCAP/FLAC 使用真实 extent 边界函数；MP3/RTF/PostScript 以启发式边界截断。
- 新增单元测试：jar-v1-manifest（4）、password（4）、jwt（5），覆盖 v1 签名 attestation 路径、MySQL native 密码、JWT HS256/RS256 round-trip。
- 新增单文件构建目标 `npm run build:standalone`（`SINGLE_FILE=1`）：把全部 JS/CSS 内联进单个 `index.html`，可直接双击从 `file://` 打开，无需静态服务器。常规 `npm run build`（多 chunk、子目录托管用）不受影响。

### Changed
- 版本号升级为 `1.0.0-beta.5`。
- 空态布局：文件输入类工具的空工作区铺满视口剩余高度，输入卡片改为顶部对齐（不再上下居中）。
- 构建日期统一为 2026-08-27（`index.html` meta、`sitemap.xml`、`lastUpdated`）。

### Fixed
- 修复移动端标签溢出：Binary/PCAP/Browser 三个工具的自定义分段控件在窄屏下可横向滚动（此前最后一个标签被裁切且无滚动条）。
- 修复 CyberChef 在窄屏下的布局：内嵌 iframe 保持 920px 桌面宽度，外层舞台横向平移，操作/配方/输出三栏不再挤压变形。
- 修复 `locatePngStart`：当签名损坏的 PNG 位于另一个签名完整的 PNG 之前时，旧逻辑会跳过损坏样本；现改为单遍升序扫描，最早出现的 PNG 优先定位（含签名缺失的修复路径）。
- 修复版本过旧横幅在网格布局下被塌缩/覆盖的问题：顶栏与横幅归入同一顶区容器，横幅不再被工具内容压盖。

## [1.0.0-beta.4] - 2026-08-16

### Changed

- **图片工作台收口**：PNG Analyzer 与 QR Decoder 合并进 Image Workbench；PNG chunk/CRC/IEND/尾部风险和二维码识别直接复用当前已打开图片，不再要求重复上传。
- **二进制工作台收口**：File Signature、Strings、Entropy、YARA 合并进 Binary Workbench，保留 Hex/结构/Embedded 页面；旧 hash/收藏/最近工具入口会自动迁移到新的 canonical workbench。
- Tool Registry 增加 `hidden` / `mergedInto` 和 canonical routing，首页、侧栏、命令面板只展示真实工作台，同时保持旧 URL hash 兼容。
- Firmware Analyzer 扫描器改用分组 native byte search，熵统计合并为单次遍历；候选对象不再默认读取 8 MiB 并二次执行完整 Carver。
- Firmware 边界解析改为按格式读取 256 KiB–2 MiB 的受控 probe，并直接调用对应 format extent resolver；父子关系改用 active interval 集合。
- Firmware 递归分析不再在小于 128 MiB 时重新读取并扫描完整源文件，只 materialize 已识别的 ZIP/gzip/zlib/TAR/CPIO 容器，并受总读取预算约束。
- Firmware 默认扫描块提升到 8 MiB，对象预计算 SHA-256 的默认预算从 256 MiB 收紧到 64 MiB/24 个对象；源文件 SHA-256 仍完整计算。
- Firmware 结果增加 scan / resolve / recursive / total timings，便于直接定位真实慢点。
- Firmware 达到对象上限后停止后续 signature 搜索（仍继续源文件 SHA-256/熵统计），避免高噪声固件在截断后继续做无意义匹配；Binary Workbench 的按需熵 Worker 使用 transferable buffer，减少一次结构化克隆。

### Verification

- 新增 workbench consolidation 回归，验证 `png/qr → image`、`fileid/strings/entropy/yara → binary` 及旧 hash 路由兼容。
- 新增 Firmware I/O 回归：16 MiB / 12 个 U-Boot signature 的样本在关闭对象预哈希时，总读取量必须低于源文件的 1.5 倍，防止重新出现“每候选 8 MiB probe + 整文件二次递归扫描”。
- 发布前仍应在完整 npm 依赖环境执行 `npm ci && npm run verify`。

## [1.0.0-beta.3] - 2026-08-16

### Added

- 新增独立 **Firmware Analyzer**：基于 `EvidenceReader`/Worker 的分块扫描、跨块 signature 命中、结构边界解析、流式 SHA-256、熵图、架构识别、Firmware triage 与 JSON scan manifest。
- Firmware 递归分析统一接入共享 container extractor，支持 ZIP/APK/JAR、gzip、zlib、TAR、CPIO，并受深度、对象数量、单对象和总膨胀量限制。
- 新增中央 Analyzer Routing，Firmware/Binary carved artifact 统一路由到 SQLite、Android、Archive、Image、Document、Disk 或 Binary 工作区。
- `.fppcase` 升级到 schema 1.1，新增 `analysis.json` 保存安全裁剪后的结构化 Analyzer 快照；继续兼容 1.0 导入。

### Changed

- Carver format 定义升级为共享 Registry，并补充 zlib、LZMA、vendor_boot、UBIFS、PEM certificate/private-key 等识别。
- Result Store 增加有界历史、订阅、案件安全快照与恢复，不再只是“每个工具一个当前结果”的临时 Map。
- Tool Handoff 从单个 pending object 升级为每目标工具的有界 FIFO 队列，并保持 5 分钟内存过期策略。
- Disk Image 工作区加入 handoff 消费，使 Firmware 中识别出的 FAT/exFAT/NTFS/EXT/ISO 对象可以真正直接送入 Disk Analyzer。
- 首页和全局工具搜索会同时检索工具的 accepts/capabilities 元数据，Firmware Analyzer 加入默认快速入口。
- Firmware 对 carved object 的 SHA-256 增加总读取预算，并预计算下一对象边界，避免大固件在解析阶段产生不受控的重复 I/O。

### Architecture

- 格式检测、container expansion、Analyzer 选择、结构化结果存储和案件序列化已从具体 React 工具中继续下沉；Binary 与 Firmware 不再维护各自的 Analyzer 路由分支。
- 大型固件默认保持分块分析；只有受限大小来源才自动进入递归容器展开，避免重新退化成全文件 `arrayBuffer()` 工作流。

### Verification

- 新增 Firmware streaming/cross-chunk、shared container extractor、Analyzer routing、Result Store/Handoff queue 与 `.fppcase` 1.1 回归。
- 独立运行样本已验证跨 chunk signature、U-Boot structural extent/architecture metadata、TAR→SQLite recursive extraction 与 Firmware Manifest 输出。
- 发布前仍应在完整 npm 依赖环境执行 `npm ci && npm run verify`。

## [1.0.0-beta.2] - 2026-08-16

### Added

- 新增 `EvidenceReader` 随机访问底层、结构化 `AnalysisEnvelope`/Result Store、Tool Runtime Registry，并让案件报告优先消费结构化分析结果。
- Firmware/File Carver 支持同类型多命中、结构边界、ZIP/gzip 安全递归展开与 carved artifact 内存直送目标 Analyzer。
- APK 增加 v1/JAR、v2、v3、v3.1 签名验证与可选 v4 `.idsig` 校验；增加本地 v2 重新签名/修复流程，可使用导入身份或临时本地身份。
- SQLite 增加 Deleted Record 结构恢复、Overflow Page 重组、历史 WAL 行版本与候选 Schema 匹配。
- PCAP 增加 TLS ClientHello/ServerHello/Certificate、SNI、ALPN、TLS 版本、JA3/JA3S 与证书 SHA-256。
- Binary Analyzer 深化 PE/ELF；新增 Disk Image Explorer、Bulk Artifact Scanner 与 Memory/Minidump Triage。
- Windows Artifact 增加 NTFS `$MFT` 与 `$UsnJrnl:$J` 解析。
- Case Reporter 增加版本化 `.fppcase` 参考型案件包与内部文件完整性验证。

### Changed

- Android/APK 与 Archive 共用 ZIP Central Directory 膨胀预检，限制异常条目数、单条/总解压体积与异常压缩比。
- `ToolHost` 收缩为薄宿主，工具懒加载与运行时依赖集中到 Registry。
- APK “签名修复”明确为重新签名；没有原开发者私钥时不会声称恢复原签名身份。

### Verification

- 新增 Disk、Bulk、Memory、MFT/USN、递归 Carver、APK v4、`.fppcase` 和 SQLite overflow 回归测试。
- 开发环境已执行源码版权头、全仓 TS/TSX 语法转译、核心解析器严格类型检查，以及 APK v1/v2/v4、SQLite overflow、Disk/MFT/USN/Memory/Bulk/Carver 的独立运行样本验证。
- 发布前仍应在完整 npm 依赖环境执行 `npm ci && npm run verify`。

## [1.0.0-beta.1] - 2026-07-23

### Changed

- 版本号从 `1.0.0-alpha.4` 升级为 `1.0.0-beta.1`。
- **案件记录 / 证据报告 全面重构**：导出按钮合并为「导出」下拉菜单，改为标签页布局（证据列表 / 报告预览 / 完整性 & 时间线），案件信息可折叠，摘要改为紧凑状态条，报告预览支持全宽查看。
- Service Worker 从 cache-first 改为 **network-first**，`CACHE_VERSION` 增加构建指纹（dist/assets 文件名 SHA1），每次重建自动清旧缓存，根除重建后工具页全挂的问题。
- 证据报告预览工具栏改为分段按钮（渲染预览 / Markdown 源码）+ 打印按钮。
- 全局复制操作增加「已复制」提示浮层，72 个 `copyText` 调用站点统一受益。
- 滚动条样式改为主题色自适应（深色模式下滚动条更清晰可见）。

### Fixed

- 修复 6 个 CSS token 从未定义的问题（`--app-mono` 被 40 处引用但从未定义，导致所有等宽 UI 回退到 sans-serif；`--app-border`、`--border-subtle`、`--text-secondary`、`--app-ok`、`--app-text-soft` 等同样缺失）。
- 修复密码工具分段按钮布局：SQL 按钮不再折行。
- 修复 `--app-mono` 未定义导致的等宽字体回退 bug（哈希值、十六进制数据、代码查看器等 40 处受影响）。

### Verification

- 137 个测试通过。
- TypeScript、版权头、生产构建、静态发布包验证通过。
- 36 个工具的布局审计通过。

## [1.0.0-alpha.4] - 2026-07-14

### Added

- 哈希页会保存已经明确计算出的文本哈希和文件哈希结果；恢复后仍可复制、筛选和导出，但必须重新选择文件才能再次计算。
- 字符串提取和熵值分析会保存已完成的分析结果，切换工具或刷新页面后可以继续查看。
- 文件分析工作区只保存受控大小的字节预览；大文件恢复后保留结果表和导出能力，需要原始上下文时再重新选择文件。
- 证据报告可以导出为不依赖外部资源的 HTML 文件，离线打开即可查看。
- 时间线支持合并多个日志或文本文件，并在 JSON 导出中保留文件名、来源和行号。
- 邮件附件和 PCAP 提取文件只在用户明确点击后计算 SHA-256。

### Changed

- 统一复制操作，在 `file://` 静态发布包和不支持 Clipboard API 的浏览器中使用降级方案。
- 浏览器工作区写入采用短暂合并，长文本编辑不会每次按键都写入存储。
- 密码、JWT 密钥/私钥和原始 `File` 对象继续保持会话内存，不写入持久化状态。

### Fixed

- 清理本地数据改为清空现有 IndexedDB 工作区记录，避免其他标签页打开数据库时出现“清理成功但数据仍在”的假成功。
- 设置页在不支持 `navigator.storage.estimate()` 的浏览器中不再因调用不存在的方法报错。

### Verification

- 85 个测试通过。
- TypeScript、版权头、生产构建、静态发布包和 36 个工具的桌面/窄屏布局审查通过。

## [1.0.0-alpha.3] - 2026-07-14

### Added

- Timeline Builder events now travel with a report item when the user explicitly selects “Add to Report”.
- Reports include parsed event count, source, format, line number, context, and the normalized timestamp in the Markdown, JSON, Bundle JSON, and preview timeline.
- Large persisted report and workspace state now falls back to the existing IndexedDB store instead of silently failing at the localStorage quota.
- Hash verification now respects filenames in standard checksum manifests while keeping standalone digest matching global.
- Report Bundle JSON can now be imported with validation and an explicit replacement confirmation.
- Reports can now verify registered source files against selected local files after an explicit SHA-256 action.

### Fixed

- Timeline report registration is kept in memory and does not add another browser-storage payload.

### Verification

- 83 tests passed.
- TypeScript, copyright-header, production-build, and static-package verification passed.

暂无未发布变更。

## [1.0.0-alpha.2] - 2026-07-14

### Added

- “加入报告”现在会登记当前工具仍可读取的源文件，记录文件名、大小、类型、修改时间和 SHA-256。
- 证据报告增加源文件清单，并把源文件数量、总大小和哈希写入 Markdown、CSV、JSON 和完整性摘要。
- 只有用户明确点击“加入报告”时才计算源文件 SHA-256，不改变普通工具的计算行为。

### Changed

- 报告清单在桌面、平板和手机宽度下保持独立滚动，长文件名和长哈希不会撑破弹窗。

### Verification

- 74 项自动测试通过。
- 36 个工具的桌面与窄屏布局审计通过。
- TypeScript、版权头和生产构建检查通过。

## [1.0.0-alpha.1] - 2026-07-14

### Added

- Started the v1.0 SQLite forensic workspace with page mapping, WAL frame provenance and printable fragments from verified free-space regions.
- Added IndexedDB-backed SQLite session restore, including locally edited working copies within a 160 MiB storage limit.
- Added a focused SQLite layout-audit scope for loaded database, editing, SQL, persistence and forensic-page checks.
- Added bidirectional TCP stream reassembly with out-of-order handling, retransmission overlap removal, sequence-gap markers and wraparound support.
- Added stream-level HTTP parsing and file extraction for messages split across TCP packets.
- Added IndexedDB restore for parsed packet captures and EML/MSG workspaces.
- Added versioned IndexedDB restore for image, browser-artifact, EVTX, and Office/PDF workspaces.
- Added focused packet-capture and email audits that verify loaded and restored states.
- Added conservative SQLite value and schema markers for sensitive columns, common identifiers, hash-like values, and external-extension actions.
- Added a local Case Notes / Evidence Report workspace with report metadata, tool-result snapshots, integrity summaries, timeline review and export formats.
- Added release checks for the open-source dependency inventory and the hash workflow contract.
- Added a layout-audit check for hidden file inputs so they remain out of the keyboard and screen-reader order.

### Changed

- Kept incomplete WAL tails visible for review while applying only frames through the last complete commit.
- Moved SQLite page and free-space inspection into a cancellable Worker task.
- Compact file-selection panels after a file has been opened so results stay closer to the top of the page.
- Combined HTTP-labelled packets into their underlying TCP conversations instead of splitting one flow by display protocol.
- Replacing a browser-artifact file now cancels the previous parse before accepting the new selection.
- Removed payload SHA-256 calculation from PCAP display serialization; hashes are kept for explicit evidence/report outputs only.
- Hash input changes now remain idle until the user explicitly starts calculation; the default selection stays at SHA-256.
- Declared both light and dark color schemes so browser-native controls follow the selected theme.
- Kept the mandatory legal confirmation dialog within stable margins on narrow mobile screens.

### Verification

- 72 automated tests across eleven test files.
- Responsive layout audit covers 36 routes, 17 populated states and 12 file-loaded states at 375 x 812, 1366 x 900, and 1920 x 1080.

## [0.9.0] - 2026-07-14

### Added

- Added a shared Worker task runner with cancellation, timeout, progress and cleanup handling.
- Added column-scoped SQLite filtering, BLOB text/hex previews and one-step undo for databases up to 32 MiB.

### Changed

- Replaced the partial in-house YARA evaluator with VirusTotal YARA-X running in WebAssembly.
- Moved EML, MSG, browser-record and Office-container parsing into cancellable Worker tasks.
- Moved EVTX, Sigma, PCAP and image byte/pixel analysis into the same cancellable Worker lifecycle.
- Unified IOC, string, Android, entropy and Registry analysis with the same cancellation, timeout and cleanup path.

### Fixed

- Prevented completed IOC and string tasks, and delayed file reads, from replacing newer input.
- Kept Clear available before IOC or string analysis has been run.
- Kept Clear and cancel actions usable while large files are being read, and prevented cancelled password operations from restoring stale results.
- Applied the default indigo theme before React starts so the first frame no longer flashes the old teal color.

### Verification

- 59 automated tests across ten test files, including YARA-X, MIME, PDF, EVTX, PCAP and Worker lifecycle coverage.
- Layout audit covers 36 routes, 17 populated states and 12 file-loaded states at 1366 x 900 in both light and dark themes.
- Production dependency audit reports no known vulnerabilities.

## [0.8.1] - 2026-07-13

### Changed

- Kept evidence inputs and analysis results in the current browser tab instead of persistent local storage, while preserving tool state during navigation.
- Reworked file and text tool empty states around one clear primary action and added practical file-size checks before expensive parsing.
- Expanded the legal notice with authorization, evidence preservation, data handling, security, result, third-party and liability boundaries.
- Refined About and Local Data settings, including a compact current-session list and clearer project links.
- Changed production asset, legal-page and CyberChef paths to support static hosting from a subdirectory.

### Fixed

- Added incremental large-file hashing, byte-level progress, cancellation and a clear SM3 size limit instead of reading every selected file into memory at once.
- Warned before closing or replacing a modified SQLite database and stopped persisting SQL query history.
- Removed legacy evidence values left in localStorage by older versions without repeatedly clearing current settings.
- Corrected stale SEO version metadata, service-worker cache naming and the cached social-image path.
- Updated the layout audit to exercise current-session inputs instead of relying on removed persistent evidence state.

### Verification

- 48 automated tests across eight test files.
- Layout audit covers 36 routes, 17 populated states and 12 file-loaded states at 1366 × 900.
- Production build, copyright headers, static-package checks and a real subdirectory deployment were verified.

## [0.8.0] - 2026-07-13

### Changed

- Refined the main evidence tools around explicit actions, compact controls, predictable result areas, and less duplicated output.
- Reworked SQLite browsing with resizable columns, in-place editing, clearer edit-mode behavior, and simpler navigation.
- Simplified image analysis to focus on preview, metadata, channel inspection, structure checks, and practical recovery output.
- Improved archive, document, packet capture, email, timestamp, Windows artifact, Registry, Plist, browser artifact, and EVTX workflows.
- Reduced large-file limits and deferred expensive filtering in tools that could otherwise stall the browser.
- Shortened legal and consent text and updated the product contact address to `toolab@digiforensics.cn`.

### Fixed

- Removed empty or never-calculated SHA-256 fields from several analysis results.
- Fixed HTML email handling, MSG body decoding, invalid-file state retention, table overflow, and inconsistent result selection.
- Added packet-capture parser coverage and expanded parser regression tests.

### Verification

- 45 automated tests across eight test files.
- TypeScript checks, copyright-header checks, production build, and static release-package verification.

## [0.7.1] - 2026-07-13

### Changed

- Shortened the About page and made Local Data fit common desktop viewports without page scrolling.
- Added a compact two-column list for tools retained in the current browser tab.

### Fixed

- Rebuilt EXIF output as a bounded table with predictable field width and wrapped values.
- Added EXIF overflow coverage to the desktop layout audit.

## [0.7.0] - 2026-07-12

### Added

- Registry Hive and Apple Plist browsers.
- Outlook MSG parsing in the email tool.
- SQLite WAL / SHM loading.
- Storage usage and quota display in Settings.
- Current-session tool management for releasing open files and results.

### Changed

- Tool pages remain mounted after they are opened, preserving state while navigating.
- SQLite columns can be resized and cells can be edited in place.
- Default accent color changed to `#4457A6`; four additional presets were added.
- Terms confirmation is a blocking modal again.
- README, Settings copy, and release notes were shortened.
- Persistent browser storage is now shown separately from current-tab memory.
- Tool loading and rendering were moved out of `App.tsx` into a dedicated host.

### Fixed

- PDF.js compatibility with Node.js 22 environments without `Promise.try`.
- Ant Design Switch styling inside tool panels.
- SQLite WAL recovery now verifies header and frame checksums and ignores corrupt tail frames.
- Generic OLE files are no longer accepted as Outlook MSG, and Registry Hive headers receive stricter validation.

## [0.6.0] - 2026-07-12

### Added

- Browser Artifact Studio for Chromium and Firefox history, downloads, cookies, logins, autofill and extension records.
- Windows EVTX Explorer with BinXML parsing, structured event filtering, raw XML and strict local Sigma matching.
- Office / PDF Forensics for PDF metadata and attachments, OOXML relationships and embedded parts, and OLE stream inspection.
- Static release ZIP generation with a SHA-256 checksum.
- Worker-based parsing for Android manifests, packet captures, IOC extraction and string extraction.

### Changed

- Reworked the desktop interface around a consistent Ant Design 5 tool layout.
- Rebuilt SQLite Browser with persistent table navigation and Browse, Structure, SQL and Changes views.
- Simplified password hash generation so bcrypt and Django PBKDF2 show only the requested result while common hashes remain available as a batch.
- Added isolated HTML email preview and reliable raw EML display.
- Changed archive browsing to read the directory first and extract entries only when requested.
- Changed image, JSON, IOC and string tools to use explicit actions instead of automatic heavy processing.
- Redesigned Settings, including Appearance, About, Local Data and a simplified open-source project list.
- Standardized upload areas, expandable sections, typography and desktop spacing across tools.

### Fixed

- Prevented raw evidence input from being stored in localStorage by affected tools.
- Moved large parsing tasks away from the main UI thread to reduce browser freezes.
- Fixed transparent select popups, collapsed-sidebar focus behavior, hidden file input accessibility and several table overflow issues.
- Corrected overly strong or ambiguous email authentication wording.

### Verification

- 31 automated tests across six test files.
- Layout audit covers 34 tool pages, 17 populated states and 12 file-loaded states.
- Production output is checked for required files, source leakage, copyright banners and size limits.

## [0.5.0] - 2026-07-12

### Changed

- The repository now publishes the complete React and TypeScript source instead of only compiled HTML, CSS and JavaScript.
- Rebuilt the interface around React 19 and Ant Design 5 with a shared workbench layout.
- The historical build workflow installs locked dependencies, verifies the source and builds `dist/`; site publishing is handled through GitHub.
- Added project copyright headers to first-party source and generated assets.

### Added

- Expanded browser-local tools for file integrity, SQLite, EML, images, archives, timestamps, traffic captures and system artifacts.
- Full build, development and deployment instructions.

### Notes

- `dist/` is generated output and is no longer committed to `main`.
- Static deployments should use the generated `dist/` package through GitHub or another configured static host.

## [0.2.0]

- Historical compiled-site release.

[Unreleased]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.3...HEAD
[1.0.3]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.1...v1.0.2
[1.0.0-rc.1]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.0-beta.7...v1.0.0-rc.1
[1.0.0-beta.5]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.0-beta.4...v1.0.0-beta.5
[1.0.0-beta.4]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.0-beta.3...v1.0.0-beta.4
[1.0.0-beta.3]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.0-beta.2...v1.0.0-beta.3
[1.0.0-beta.2]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.0-beta.1...v1.0.0-beta.2
[1.0.0-beta.1]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.0-alpha.4...v1.0.0-beta.1
[1.0.0-alpha.4]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.0-alpha.3...v1.0.0-alpha.4
[1.0.0-alpha.3]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.0-alpha.2...v1.0.0-alpha.3
[1.0.0-alpha.2]: https://github.com/DyNooob/ForensicsPP/compare/v1.0.0-alpha.1...v1.0.0-alpha.2
[1.0.0-alpha.1]: https://github.com/DyNooob/ForensicsPP/compare/v0.9.0...v1.0.0-alpha.1
[0.9.0]: https://github.com/DyNooob/ForensicsPP/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/DyNooob/ForensicsPP/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/DyNooob/ForensicsPP/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/DyNooob/ForensicsPP/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/DyNooob/ForensicsPP/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/DyNooob/ForensicsPP/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/DyNooob/ForensicsPP/releases/tag/v0.5.0
