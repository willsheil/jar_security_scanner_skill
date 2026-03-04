---
name: jar-security-scanner
description: JAR包安全扫描工具。使用 AI 启发式分类（多 LLM 投票机制）智能识别并跳过第三方开源组件，只扫描自定义应用代码。使用 Skill 目录中的工具扫描指定路径下的 JAR 文件，动态学习第三方组件模式，并将合并后的漏洞信息输出到 result.json，文件摘要输出到 scan_summary.json。当用户提到 JAR 扫描、JAR 文件安全审计、Java 归档文件漏洞扫描，或需要扫描 JAR 包的安全问题时使用此技能 - 即使用户没有明确说 "JAR 安全扫描器"。
---

# JAR 安全扫描器

此技能使用多个扫描工具扫描 JAR 包的安全漏洞，具备 AI 第三方组件检测能力。

## 项目结构

```
jar-security-scanner/
├── SKILL.md                    # 本文件 - 技能说明
├── scripts/
│   ├── jar_scanner.py          # 主扫描器编排
│   ├── llm_client.py           # 多 LLM 客户端（含硬编码配置）
│   └── third_party_classifier.py # AI 组件分类器
├── Skill/                       # 扫描工具目录
│   └── dependency-check-wrapper.py
├── .env                         # LLM 配置（可选，覆盖硬编码配置）
├── third_party_cache.json       # 分类缓存（自动生成）
├── third_party_patterns.json    # 学习的模式（自动生成）
└── classification.log           # 分类日志（自动生成）
```

## 功能概述

1. **扫描 JAR 文件** - 扫描指定路径下或提供的列表中的 JAR 文件
2. **AI 智能识别第三方组件** - 使用多 LLM 投票机制，动态学习第三方模式
3. **跳过第三方开源组件** - 通过三层检测机制识别并跳过（动态模式 + Manifest + AI）
4. **运行扫描工具** - 按顺序运行 `Skill/` 目录中的工具
5. **合并所有发现** - 整合所有工具的检测结果
6. **输出详细结果** - 以 JSON 格式输出到 `result.json`
7. **输出文件摘要** - 输出 `scan_summary.json`，包含所有已处理文件、开源状态和漏洞数量

## 前置条件

- 指定路径下必须存在要扫描的 JAR 文件
- `Skill/` 目录中必须存在扫描工具
- 每个工具必须输出 JSON 格式的结果
- **LLM 配置**：默认硬编码在 `scripts/llm_client.py` 中，也可通过 `.env` 文件配置（可选）

## 如何识别第三方组件（三层检测机制）

使用以下三层机制判断是否跳过第三方开源包（按优先级从快到慢）：

### 第一层：动态文件名模式（从 AI 学习）

检查 JAR 文件名是否匹配 `third_party_patterns.json` 中的模式：
- 这些模式是 AI 在之前扫描中学习并保存的
- 例如：`spring-.*\.jar$`、`guava-.*\.jar$`、`hutool-.*\.jar$`
- **注意**：不使用硬编码模式，避免对自定义应用产生误报

### 第二层：Manifest 供应商检查

对于每个 JAR 文件，检查 `META-INF/MANIFEST.MF` 文件：
- 查找 `Implementation-Vendor`、`Bundle-Vendor` 字段
- 检查是否匹配已知供应商（Oracle、Eclipse、JBoss、Red Hat、Pivotal、VMware 等）
- 检查 `Implementation-Title` 是否包含开源项目名称（spring、apache、commons、google 等）
- 检查 `Bundle-SymbolicName` 是否匹配开源包前缀（org.springframework、org.apache 等）

### 第三层：AI 启发式分类（核心能力）

如果前两层都无法确定，使用 LLM 进行智能分类：

#### 多 LLM 投票机制
- 可配置多个 LLM（硬编码在 `llm_client.py` 中或通过 `.env` 文件）
- 每个 LLM 独立判断该 JAR 是否为第三方开源组件
- **多数投票决定**最终结果

#### 置信度级别
| 置信度 | 条件 | 行为 |
|--------|------|------|
| `high` | 所有 LLM 一致同意 | 跳过扫描 |
| `medium` | 多数 LLM 同意 | 跳过扫描 |
| `low` | 平局或无 LLM 配置 | 继续扫描（安全回退） |

#### 动态模式学习
当 AI 确认某个 JAR 是第三方组件时：
1. 提取组件信息（名称、模式、供应商）
2. 将模式保存到 `third_party_patterns.json`
3. 后续扫描可直接匹配，无需再次调用 LLM

#### LLM 配置

**方式一：硬编码配置（推荐）**

编辑 `scripts/llm_client.py` 中的 `HARDCODED_CONFIG` 部分：

```python
HARDCODED_CONFIG = {
    # Base URL for the LLM API (shared by all models)
    "base_url": "https://api.siliconflow.cn/v1",

    # API key for authentication (shared by all models)
    "api_key": "your-api-key-here",

    # List of model IDs to use for voting
    "model_ids": [
        "model-id-1",
        "model-id-2",
        "model-id-3",
    ],

    # Request timeout in seconds
    "timeout": 30,
}
```

**方式二：.env 文件**

在 skill 目录下创建 `.env` 文件：

```bash
# 全局 BASE_URL（所有模型共享）
LLM_BASE_URL=https://api.openai.com/v1

# 模型配置（支持多个）
LLM_1_MODEL_ID=gpt-4o-mini
LLM_1_API_KEY=sk-xxx

LLM_2_MODEL_ID=claude-3-haiku-20240307
LLM_2_API_KEY=sk-ant-xxx
```

**优先级**：`.env` 文件 > 硬编码配置

#### 缓存机制
- 分类结果缓存到 `third_party_cache.json`
- 避免对同一文件重复调用 LLM
- 分类日志记录到 `classification.log`

**判断逻辑**：如果任一层表明该 JAR 是第三方组件，则跳过扫描。**安全回退**：如果 AI 分类失败，默认继续扫描。

## 扫描流程

### 步骤一：发现 JAR 文件

如果用户提供**目录路径**：
- 递归查找该目录下所有 `.jar` 文件
- 使用上述识别方法过滤掉第三方组件

如果用户提供**JAR 文件列表**：
- 验证每个文件是否存在
- 过滤掉第三方组件

### 步骤二：识别可用工具

列出 `Skill/` 目录中所有可执行文件/脚本：
- Unix 系统：`find Skill/ -type f -executable`
- Windows 系统：扫描 `Skill/` 目录中的 `.exe`、`.bat`、`.cmd`、`.ps1`、`.sh` 文件
- 按字母顺序排序工具以确保一致的执行顺序

### 步骤三：顺序执行扫描

对于每个（通过过滤的）JAR 文件：
1. 为此 JAR 初始化空的漏洞列表
2. 对于 `Skill/` 目录中的每个工具（按排序顺序）：
   - 以 JAR 文件路径作为输入执行工具
   - 捕获工具的 JSON 输出
   - 解析 JSON 并提取漏洞信息
   - 将漏洞合并到该 JAR 的漏洞列表中
3. 存储合并后的结果

### 步骤四：生成 result.json

输出格式（JSON）：

```json
{
  "scan_timestamp": "2025-02-25T17:25:39Z",
  "scan_directory": "/path/to/jars",
  "total_jars_found": 10,
  "jars_scanned": 5,
  "jars_skipped": 5,
  "results": [
    {
      "jar_file": "myapp.jar",
      "file_path": "/path/to/myapp.jar",
      "vulnerabilities": [
        {
          "tool": "tool-name",
          "severity": "HIGH",
          "cve": "CVE-2024-1234",
          "title": "反序列化漏洞",
          "description": "漏洞的详细描述",
          "affected_component": "com.example.VulnerableClass",
          "remediation": "升级到版本 X.Y.Z 或应用补丁"
        }
      ]
    }
  ]
}
```

**重要说明**：
- 如果 JAR 没有漏洞，仍需包含它，使用空的 `vulnerabilities` 数组
- 将所有工具的漏洞合并到每个 JAR 的单个列表中
- 包含发现每个漏洞的工具名称以便追溯
- 优雅处理工具失败或产生无效 JSON 的情况（记录错误，继续执行）

### 步骤五：生成 scan_summary.json

生成摘要文件 `scan_summary.json`，记录所有已处理的 JAR 文件，格式如下：

```json
{
  "scan_timestamp": "2025-02-25T17:25:39Z",
  "scan_directory": "/path/to/jars",
  "files": [
    {
      "file_name": "myapp-core-1.0.0.jar",
      "is_open_source": false,
      "vulnerability_count": 3
    },
    {
      "file_name": "spring-context-5.3.20.jar",
      "is_open_source": true,
      "vulnerability_count": 0
    },
    {
      "file_name": "commons-lang3-3.12.0.jar",
      "is_open_source": true,
      "vulnerability_count": 0
    },
    {
      "file_name": "myapp-utils-2.1.0.jar",
      "is_open_source": false,
      "vulnerability_count": 0
    }
  ],
  "summary": {
    "total_files": 4,
    "open_source_files": 2,
    "custom_files": 2,
    "total_vulnerabilities": 3
  }
}
```

**字段说明**：
- `file_name`：JAR 文件名（非完整路径）
- `is_open_source`：如果文件被识别为第三方开源组件则为 `true`，否则为 `false`
- `vulnerability_count`：发现的漏洞数量。开源组件始终为 `0`（因为被跳过）

**重要说明**：
- 此文件必须包含发现阶段找到的所有 JAR 文件，包括已扫描和已跳过的
- 开源组件的 `vulnerability_count` 始终为 `0`，因为它们未被扫描
- 非开源组件显示扫描工具检测到的实际漏洞数量

## 错误处理

- 如果工具执行失败：记录错误，继续执行下一个工具
- 如果工具产生无效 JSON：记录错误，继续执行下一个工具
- 如果 `Skill/` 目录不存在：向用户报告错误，退出
- 如果过滤后没有找到 JAR 文件：向用户报告，创建空的 result.json，设置 `jars_scanned: 0`

## 使用示例

**场景一：扫描目录**
```
用户：扫描 /opt/myapp/lib 中所有 JAR 的安全漏洞
```

**场景二：扫描特定 JAR**
```
用户：扫描这些 JAR 文件：/path/to/app1.jar、/path/to/app2.jar
```

**场景三：自定义工具目录**
```
用户：使用 /custom/tools 中的工具扫描 /myapp/jars 中的 JAR
```

## 预期输出

- 当前工作目录下的 `result.json` 文件，包含详细的漏洞发现
- 当前工作目录下的 `scan_summary.json` 文件，包含所有已处理文件的摘要
- `third_party_cache.json` - AI 分类结果缓存
- `third_party_patterns.json` - 动态学习的第三方模式
- `classification.log` - 分类日志文件
- 控制台输出的摘要统计信息：
  - AI 分类器状态（启用/禁用）
  - 发现的 JAR 总数
  - 已扫描的 JAR（非第三方）
  - 已跳过的 JAR（第三方）
  - 发现的漏洞总数
  - 按严重程度分类（CRITICAL、HIGH、MEDIUM、LOW）
  - 分类方法统计

## 实现注意事项

实现此技能时：
1. 使用 Python 编写主脚本（便于 JSON 处理和 LLM API 调用）
2. 创建用于第三方检测的辅助函数（文件名检查 + manifest 检查 + AI 分类）
3. 使用 `subprocess` 或 `os.system` 执行扫描工具
4. 使用 `json` 模块解析和写入结果
5. 确保脚本跨平台兼容（Windows/Unix）
6. 添加详细模式选项以便调试
7. 使用标准库 `urllib.request` 调用 LLM API（无外部依赖）
8. 支持多 LLM 配置和投票机制
9. 实现分类缓存和动态模式学习

## 环境变量

| 变量 | 描述 | 默认值 |
|------|------|--------|
| `JAR_SCANNER_HOME` | 数据文件的基础目录（缓存、模式、日志） | 自动检测 |
| `JAR_SCANNER_DEBUG` | 启用调试输出（`1`、`true` 或 `yes`） | 禁用 |
| `LLM_BASE_URL` | LLM API 基础 URL（覆盖硬编码配置） | 来自 `HARDCODED_CONFIG` |
| `LLM_API_KEY` | LLM API 密钥（覆盖硬编码配置） | 来自 `HARDCODED_CONFIG` |
| `LLM_TIMEOUT` | 请求超时时间（秒） | `30` |

## 调试模式

启用调试输出以便排查问题：

```bash
# Linux/macOS
export JAR_SCANNER_DEBUG=1
python scripts/jar_scanner.py /path/to/jars

# Windows
set JAR_SCANNER_DEBUG=1
python scripts/jar_scanner.py /path/to/jars
```

调试模式会显示：
- 配置加载过程
- LLM 客户端初始化
- 每个 JAR 使用的分类方法
- 正在访问的文件路径

## 输出文件

| 文件 | 说明 |
|------|------|
| `result.json` | 详细的漏洞发现结果 |
| `scan_summary.json` | 所有已处理文件的摘要（包含开源状态） |
| `third_party_cache.json` | AI 分类结果缓存（持久化） |
| `third_party_patterns.json` | 动态学习的第三方模式（持久化） |
| `classification.log` | 每个 JAR 的分类日志 |

## 无 LLM 时的行为

- 默认使用 `scripts/llm_client.py` 中的硬编码配置
- 如果硬编码配置为空且 `.env` 文件不存在，扫描器仍可工作
- 仅使用文件名模式和 manifest 检查识别第三方组件
- 安全回退：无法确定时默认继续扫描
