#!/usr/bin/env node
import { runStdioServer, SERVER_VERSION } from '../src/server.mjs';

const HELP = `cage-mcp-server ${SERVER_VERSION}

An MCP server with offline security tools. It speaks JSON-RPC on standard input
and output, so an MCP client starts it, for example:

  claude mcp add cage-security -- npx -y cage-mcp-server@${SERVER_VERSION}

Options:
  -v, --version  Print the version
  -h, --help     Show this help

Without an option it waits for a client and prints nothing.
https://github.com/draarivpatel-ui/cage-mcp-server
`;

const option = process.argv[2];
if (option === '--version' || option === '-v') {
  process.stdout.write(`${SERVER_VERSION}\n`);
} else if (option === '--help' || option === '-h') {
  process.stdout.write(HELP);
} else {
  const server = runStdioServer();
  process.once('beforeExit', () => {
    if (server.outputBroken) process.exitCode = 1;
  });
}
