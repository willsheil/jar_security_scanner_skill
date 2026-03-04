#!/usr/bin/env python3
import json
import urllib.request

prompt = {
    "role": "user",
    "content": """请分析以下JAR文件名，判断它是否为开源第三方组件：

文件名: asm-9.6.jar

请回答：
- 如果是开源第三方组件（如Spring、Apache Commons、Google Guava、Jackson、Log4j、ASM、Hutool等），回答"是"
- 如果是自定义应用代码，回答"否"

只回答"是"或"否"中的一个词。""",
}

data = json.dumps(
    {
        "model": "deepseek-ai/DeepSeek-R1-Distill-Qwen-7B",
        "messages": [prompt],
        "max_tokens": 50,
        "temperature": 0,
    }
).encode("utf-8")

headers = {
    "Content-Type": "application/json",
    "Authorization": "Bearer sk-hwjslmewlkfjfrqqsjsszleqetmufavztmbxcypedrgfgdnq",
}

req = urllib.request.Request(
    "https://api.siliconflow.cn/v1/chat/completions",
    data=data,
    headers=headers,
    method="POST",
)

with urllib.request.urlopen(req, timeout=30) as response:
    raw = response.read()
    print("Raw response length:", len(raw))
    print("First 200 bytes:", raw[:200])
    print("Decoded:", raw.decode("utf-8")[:200])
