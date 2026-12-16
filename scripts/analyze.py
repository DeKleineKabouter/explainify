import asyncio
import sys
import json
import subprocess
import os
import shutil
import logging
import Semgrep
import threading
from openai import AsyncOpenAI
from typing import List, Sequence
from datetime import datetime
from pathlib import Path

# AI client configuration
# client = AsyncOpenAI(
#     base_url="https://chat.science.ru.nl/api",
#     api_key=os.environ["LLM_API_KEY"],
#     timeout=120.0,
#     max_retries=0,  
# )
# MODEL_NAME = "gemma4:31b"

client = AsyncOpenAI(
    base_url="http://127.0.0.1:11435/v1",
    api_key="ollama",   # ignored by Ollama, but required by the client
    timeout=120.0,
    max_retries=0,
)
MODEL_NAME = "qwen2.5-coder:7b"

logging.basicConfig(level=logging.INFO)
logging.getLogger("httpx2").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)

# System prompt templates
SYSTEM_TEMPLATE = """
You are an assistant with expertise in explaining
software security vulnerabilities in code snippets. You will
be given a code snippet and the Semgrep findings for the code.

Your task is:
1. Analyze the "Code Context" and the specific "Vulnerable Snippet".
2. Explain the vulnerability using the Semgrep finding as a guide.
3. Determine why this specific pattern is dangerous in this context.

Provide your explanation by filling in the following template:
{template}
"""

BASIC_TEMPLATE = """
- Vulnerability Type: 
- Severity: 
- Root cause:
- Suggested fix: [do not mention the message, describe it as if you suggested the fix]
"""

DETAILED_TEMPLATE = """
- Vulnerability Type: 
- Severity: 
- Root cause:
- Exploit scenario:
- Why it happens:
- Security implications:
- Suggested fix: [do not mention the message, describe it as if you suggested the fix]
"""

# User prompt templates
USER_TEMPLATE = """
The code below was flagged by Semgrep. Explain the vulnerability detected in the code to
a developer who has {level} experience in software security.

{semgrep_findings}

Here is the code to analyze:

Code Context (Surrounding lines):
{file_lines}

Vulnerable Snippet (Flagged lines):
{code_snippet}
"""

SEMGREP_FINDING_TEMPLATE = """
Semgrep Message: "{semgrep_message}"

Related CWEs: {cwe_id}
Severity: {severity}
"""

SEVERITY_RANK = {
    "INFO": 1,
    "WARNING": 2,
    "ERROR": 3,
}

async def call_LLM(system_prompt: str, user_prompt: str) -> str:
    try:
        response = await client.chat.completions.create(
            model=MODEL_NAME,
            messages=[
                {
                    'role': 'system',
                    'content': system_prompt
                },
                {
                    'role': 'user',
                    'content': user_prompt
                }
            ],
            temperature=0.7,
        )
        
        content = response.choices[0].message.content
        if content is None:
            raise ValueError("AI response did not contain text.")
        return content
        
    except Exception as e:
        logger.error(f"Error generating response: {str(e)}")
        return "Error generating explanation from AI."

def watch_for_cancel(loop, task):
    for line in sys.stdin:
        if line.strip() == "CANCEL":
            loop.call_soon_threadsafe(task.cancel)
            return

def run_semgrep(
    target_file: str,
    config: str,
    include_patterns: Sequence[str] = (),
    exclude_patterns: Sequence[str] = (),
    severity_filter: str = "INFO"
) -> List:
    # Using full path to the output file, otherwise it's safed somewhere else
    script_dir = os.path.dirname(os.path.abspath(__file__))
    output_file = os.path.join(script_dir, "semgrep_temp_results.json")
    
    semgrep_executable = shutil.which("semgrep")
    if semgrep_executable is None:
        raise FileNotFoundError(
            "Semgrep was not found on PATH. Install it and ensure the semgrep "
            "command is available."
        )

    # Commands used to run Semgrep
    cmd = [
        semgrep_executable, "scan",
        f"--config={config}",
        "--verbose",
        "--no-git-ignore",
        "--json",
        "--output", output_file,
    ]
    # Filtering by severity
    if severity_filter.upper() == "ERROR":
        cmd.extend(["--severity", "ERROR"])
    if severity_filter.upper() == "WARNING":
        cmd.extend(["--severity", "ERROR", "--severity", "WARNING"])

    # Adding include and exclude patterns to the command
    for pattern in include_patterns:
        cmd.extend(["--include", pattern])
    for pattern in exclude_patterns:
        cmd.extend(["--exclude", pattern])
    cmd.append(target_file)

    try:
        subprocess.run(cmd, capture_output=True, text=True)

        if not os.path.exists(output_file):
            return []

        with open(output_file, 'r') as f:
            data = json.load(f)      
        return data.get('results', [])
        
    except Exception as e:
        sys.stderr.write(f"Semgrep Error: {str(e)}\n")
        return []
    
def extract_code_context(base_path: str, relative_path: str, start_line: int, end_line: int) -> str:
    if os.path.isfile(base_path):
        file_to_open = base_path
    else: 
        file_to_open = os.path.join(base_path, relative_path)
    
    try: 
        with open(file_to_open, 'r', encoding='utf-8', errors='replace') as f: 
            lines = f.readlines()
        
        context_start = max(0, start_line - 5)
        context_end = min(len(lines), end_line + 2)
        return "".join(lines[context_start:context_end])
    except Exception: 
        return "Could not read source file."

async def main():
    if len(sys.argv) < 2:
        sys.exit(1)

    config = json.loads(os.environ.get("EXPLAINIFY_CONFIG", "{}"))

    semgrepConfig = config.get("semgrepConfig", "auto")
    semgrepInclude = config.get("semgrepInclude", [])
    semgrepExclude = config.get("semgrepExclude", [])
    severitySemgrep = config.get("severitySemgrep", "INFO")
    severityAI = SEVERITY_RANK[config.get("severityAI", "INFO").upper()]
    level = config.get("level", "beginner")
    detailed = config.get("detailed", True)
    outputDir = config.get("outputDir", "./.explainify/runs")
    savePrompt = config.get("savePrompt", False)

    target_file_path = sys.argv[1]
    findings = run_semgrep(target_file_path, semgrepConfig, semgrepInclude, semgrepExclude, severitySemgrep)

    sm = Semgrep.Semgrep()
    sm.set_results()
    results_list = sm.result_list
    explanations = {}
    user_prompts = {}

    completed = 0
    total = 0

    template = DETAILED_TEMPLATE if detailed else BASIC_TEMPLATE
    system_prompt = SYSTEM_TEMPLATE.format(template=template)

    # Looping through the results from Semgrep by file
    for file in results_list:
        with open(file, 'r', encoding='utf-8') as f: 
            all_lines = f.readlines()
        all_lines_final = "".join(all_lines)

        findings_by_range = {}
        for finding in results_list[file]:
            start = finding['start_line']['line']
            end = finding['end_line']['line']
            findings_by_range.setdefault((start, end), []).append(finding)

        # Group multiple findings with the same code range together and create a single prompt for the AI
        for (start, end), grouped_findings in findings_by_range.items():
            messages = [finding['message'] for finding in grouped_findings]
            severities = [finding['severity'] for finding in grouped_findings]
            vulnerabilities = [finding['vuln_ids'] for finding in grouped_findings]

            if len(messages) > 1:
                semgrep_findings = "Multiple Semgrep findings apply to this code range. \n"
                for i in range(len(messages)):
                    semgrep_findings += "Finding {i}: ".format(i=i+1) + SEMGREP_FINDING_TEMPLATE.format(
                        semgrep_message=messages[i],
                        cwe_id=vulnerabilities[i],
                        severity=severities[i]
                    ) + "\n"
            else:
                semgrep_findings =  SEMGREP_FINDING_TEMPLATE.format(
                    semgrep_message=messages[0],
                    cwe_id=vulnerabilities[0],
                    severity=severities[0]
                )

            code_snippet = extract_code_context(target_file_path, file, start, end)
            user_prompt = USER_TEMPLATE.format(
                semgrep_findings=semgrep_findings,
                file_lines=all_lines_final,
                code_snippet=code_snippet,
                level=level
            )

            # This checks if the file name is already in the final results
            if file not in explanations:
                explanations[file] = []
                user_prompts[file] = []

            explanations[file].append(
                {
                    "line": start,
                    "endLine": end,
                    "severities": severities,
                    "messages": messages,
                    "user_prompt": user_prompt if savePrompt else None,
                    "ai_explanation": "Not generated.",
                    "vulnerability": vulnerabilities
                }
            )
            user_prompts[file].append(user_prompt)
            total += 1

    task = asyncio.current_task()
    threading.Thread(
        target=watch_for_cancel,
        args=(asyncio.get_running_loop(), task),
        daemon=True,
    ).start()

    logger.info(f"Starting AI analysis for {total} finding groups.")

    # Only now, after parsing all the semgrep results, we do the LLM calls.
    try:
        for file in user_prompts:
            for i, user_prompt in enumerate(user_prompts[file]):
                group_severity = max(
                    SEVERITY_RANK.get(severity.upper(), 3)
                    for severity in explanations[file][i]["severities"]
                )
                # Skip the AI call if every finding in the group is below the threshold.
                if group_severity < severityAI:
                    completed += 1
                    explanations[file][i]["ai_explanation"] = "Skipped due to severity filter."
                    logger.info(f"Skipping AI call {completed}/{total} due to severity filter.")
                    continue

                explanation = (await call_LLM(system_prompt, user_prompt)).lstrip()
                completed += 1
                explanations[file][i]["ai_explanation"] = explanation

                # Logging the progress of the analysis
                logger.info(f"Completed AI call {completed}/{total}.")

    except asyncio.CancelledError:
        logger.info("Analysis cancelled; keeping completed results.")

    

    # Save the results to a JSON file for debugging purposes
    out_dir = Path(outputDir) 
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    # Add metadata to the record (not sent to Typescript)
    record = {
        "meta": {
                "timestamp": stamp,
                "settings": config, 
                "model": MODEL_NAME,
        },
        "explanations": explanations,
    }

    out_file = out_dir / f"run-{stamp}.json"
    out_file.write_text(json.dumps(record, indent=2), encoding="utf-8")
    logger.info("Saved run to: %s", out_file)

    # Printing this ensures that the typescript file gets the explanations
    print(json.dumps(explanations, indent=2), flush=True)
    sm.delete_semgrep_file()

if __name__ == "__main__":
    asyncio.run(main())