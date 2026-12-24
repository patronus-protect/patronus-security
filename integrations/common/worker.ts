// SPDX-License-Identifier: MIT
// The checks in a thread of their own: loading the models takes seconds and a long text can too, and the
// agent goes on meanwhile. This file is both sides, so it works under any name it is built or bundled to.
import { Worker, parentPort, workerData } from "node:worker_threads";

import { Guard, type Checked, type Piece, type Settings } from "./guard.ts";

type Method = "load" | "pieces" | "input" | "toolResult" | "answer" | "command";
type Request = { id: number; settings: Partial<Settings>; method: Method; args: unknown[] };
type Answer = { id: number; value?: unknown; error?: string };

// One thread for the whole process: an agent may start a plugin once per project, and the loaded models stay.
let worker: Worker | undefined;
let calls = 0;
const pending = new Map<number, { resolve: (value: any) => void; reject: (error: Error) => void }>();

function start(): Worker {
  const started = new Worker(new URL(import.meta.url), { workerData: { patronus: true } });
  started.on("message", ({ id, value, error }: Answer) => {
    const call = pending.get(id);
    pending.delete(id);
    if (!pending.size) started.unref();
    if (error === undefined) call?.resolve(value);
    else call?.reject(new Error(error));
  });
  const ended = (error: Error) => {
    if (worker !== started) return;
    worker = undefined;
    for (const { reject } of pending.values()) reject(error);
    pending.clear();
  };
  started.on("error", ended);
  started.on("exit", (code) => ended(new Error(`the check thread ended with code ${code}`)));
  return started;
}

/** A `Guard` in the thread. A call fails when the check fails or the thread ends; the next one starts a new thread. */
export class WorkerGuard {
  private readonly settings: Partial<Settings>;

  constructor(settings: Partial<Settings>) {
    this.settings = settings;
  }

  load = (): Promise<void> => this.call("load");
  pieces = (text: string): Promise<Piece[]> => this.call("pieces", text);
  input = (text: string): Promise<Checked> => this.call("input", text);
  toolResult = (text: string, shellOutput: boolean): Promise<Checked> => this.call("toolResult", text, shellOutput);
  answer = (text: string): Promise<Checked> => this.call("answer", text);
  command = (command: string, prior: object[]): Promise<ReturnType<Guard["command"]>> => this.call("command", command, prior);

  private call(method: Method, ...args: unknown[]): Promise<any> {
    return new Promise((resolve, reject) => {
      worker ??= start();
      const id = calls++;
      pending.set(id, { resolve, reject });
      worker.ref();  // the thread keeps the process alive only while a call waits
      worker.postMessage({ id, settings: this.settings, method, args } satisfies Request);
    });
  }
}

// OpenCode 1 runs plugins in a thread too, so `isMainThread` does not tell.
if (parentPort && workerData?.patronus) {
  const port = parentPort;
  port.on("message", ({ id, settings, method, args }: Request) => {
    try {
      // Cheap: the scanners behind a Guard are shared per configuration.
      const guard = new Guard(settings);
      port.postMessage({ id, value: (guard[method] as (...args: unknown[]) => unknown)(...args) } satisfies Answer);
    } catch (error) {
      port.postMessage({ id, error: error instanceof Error ? error.message : String(error) } satisfies Answer);
    }
  });
}
