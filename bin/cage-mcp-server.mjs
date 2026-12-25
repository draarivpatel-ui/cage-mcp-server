#!/usr/bin/env node
import { runStdioServer } from '../src/server.mjs';

const server = runStdioServer();
process.once('beforeExit', () => {
  if (server.outputBroken) process.exitCode = 1;
});
