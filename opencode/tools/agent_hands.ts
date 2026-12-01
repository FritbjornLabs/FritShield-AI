import { spawn } from "child_process";
import os from "os";
import { tool } from "@opencode-ai/plugin";

const agentHandsTool = tool({
  name: "agent_hands",
  description:
    "Executes Sentinel Stack desktop automation via /usr/local/bin/agent-hands (defaults to local Ollama with unlimited steps).",
  inputSchema: {
    type: "object",
    properties: {
      mission: {
        type: "string",
        description: "The mission prompt to execute for the desktop agent.",
      },
      provider: {
        type: "string",
        enum: ["ollama", "auto", "gemini"],
        description:
          "Inference backend: 'ollama' (local $0.00 default), 'auto' (Ollama first, Gemini fallback), or 'gemini' (cloud).",
      },
      max_steps: {
        type: "integer",
        description: "Maximum steps (0 = unlimited, default: 0).",
      },
    },
    required: ["mission"],
  },
  execute: async ({
    mission,
    provider = "ollama",
    max_steps = 0,
  }: {
    mission: string;
    provider?: "ollama" | "auto" | "gemini";
    max_steps?: number;
  }) => {
    const command = "/usr/local/bin/agent-hands";
    const args = [
      "--provider",
      provider,
      "--max-steps",
      String(max_steps),
      "--mission",
      mission,
    ];
    const uid = typeof process.getuid === "function" ? process.getuid() : 1000;
    const env = {
      ...process.env,
      DISPLAY: process.env.DISPLAY || ":0",
      XAUTHORITY:
        process.env.XAUTHORITY || `/run/user/${uid}/gdm/Xauthority`,
    };

    const { stdout, stderr } = await new Promise<{
      stdout: string;
      stderr: string;
    }>((resolve, reject) => {
      const child = spawn(command, args, {
        cwd: os.homedir(),
        env,
        stdio: ["ignore", "pipe", "pipe"],
      });

      let outBuf = "";
      let errBuf = "";

      child.stdout.on("data", (chunk: Buffer) => {
        outBuf += chunk.toString();
      });
      child.stderr.on("data", (chunk: Buffer) => {
        errBuf += chunk.toString();
      });
      child.on("error", (err: Error) => {
        reject(new Error(`Failed to launch agent-hands: ${err.message}`));
      });
      child.on("close", (code: number | null) => {
        if (code !== 0) {
          reject(
            new Error(
              `agent-hands exited with code ${code}.\n${errBuf || outBuf}`
            )
          );
          return;
        }
        resolve({ stdout: outBuf.trim(), stderr: errBuf.trim() });
      });
    });

    return stdout || stderr || "Agent execution finished successfully.";
  },
});

export default agentHandsTool;
