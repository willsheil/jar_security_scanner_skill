#!/usr/bin/env python3
import json
import urllib.request

data = json.dumps(
    {
        "model": "deepseek-ai/DeepSeek-R1-Distill-Qwen-7B",
        "messages": [
            {
                "role": "user",
                "content": "Is this a third-party library? Answer yes or no: asm-9.6.jar",
            }
        ],
        "max_tokens": 10,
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
    print("Raw bytes (first 100):", raw[:100])
    print("Decoded UTF-8:", raw.decode("utf-8"))
