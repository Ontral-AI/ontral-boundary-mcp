---
name: Adapter request
about: Ask for support of an environment format other than Harbor task directories
title: "adapter: "
labels: ["adapter"]
---

## Format

- Name and link to its public specification:
- Who produces environments in this format:

## How a task is laid out

Where are the task text, the grader, the reward signal, the reference solution, the runtime (image or Dockerfile) and the declared network? A directory listing of one small public example helps.

## What Boundary should check

Which integrity questions matter most for this format (reward without the task, hidden state, cross-run state, determinism, other)?

## Can you help?

Adapters are contributed through the `ontral_boundary.adapters` entry point; see `docs/ADAPTER_GUIDE.md`. Fixtures with a positive, a negative and a control case are the most useful contribution.
