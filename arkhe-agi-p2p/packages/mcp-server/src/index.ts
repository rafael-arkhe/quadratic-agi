import { getProvenanceTool } from "./tools/get-provenance";
import { verifyAfirTool } from "./tools/verify-afir";
import {
  PROFILE_ID,
  verifyMmrConsistencyTool,
  verifyMmrTool,
} from "./tools/verify-mmr";

export {
  PROFILE_ID,
  getProvenanceTool,
  verifyAfirTool,
  verifyMmrConsistencyTool,
  verifyMmrTool,
};

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: {
    type: "object";
    properties: Record<string, { type: string; description: string }>;
    required: string[];
  };
}

export const MCP_TOOLS: McpToolDefinition[] = [
  {
    name: "get-provenance",
    description:
      "Consulta metadados de proveniência pós-quântica (AFiR ML-DSA-65) de uma sessão de inferência.",
    inputSchema: {
      type: "object",
      properties: {
        sessionId: {
          type: "string",
          description: "Identificador da sessão de inferência.",
        },
      },
      required: ["sessionId"],
    },
  },
  {
    name: "verify-afir",
    description: "Verifica a estrutura de um recibo AFiR em JSON.",
    inputSchema: {
      type: "object",
      properties: {
        receiptJson: {
          type: "string",
          description: "Recibo AFiR serializado em JSON.",
        },
      },
      required: ["receiptJson"],
    },
  },
  {
    name: "verify-mmr",
    description:
      "Verifica uma prova de inclusão MMR no perfil canônico AKG-MMR-v2 via verificador WASM.",
    inputSchema: {
      type: "object",
      properties: {
        bundleJson: {
          type: "string",
          description: "Pacote JSON contendo mmr_proof e sealed_checkpoint.",
        },
      },
      required: ["bundleJson"],
    },
  },
  {
    name: "verify-mmr-consistency",
    description:
      "Verifica uma prova de consistência append-only MMR no perfil canônico AKG-MMR-v2 via verificador WASM.",
    inputSchema: {
      type: "object",
      properties: {
        bundleJson: {
          type: "string",
          description: "Pacote JSON contendo a prova de consistência MMR.",
        },
      },
      required: ["bundleJson"],
    },
  },
];

export async function handleToolCall(
  name: string,
  args: Record<string, unknown> | undefined
): Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }> {
  const safeArgs = args ?? {};

  switch (name) {
    case "get-provenance": {
      const sessionId = String(safeArgs.sessionId ?? "");
      const result = await getProvenanceTool(sessionId);
      return {
        content: [{ type: "text", text: JSON.stringify(result) }],
      };
    }
    case "verify-afir": {
      const receiptJson = String(safeArgs.receiptJson ?? "");
      const result = await verifyAfirTool(receiptJson);
      return {
        content: [{ type: "text", text: JSON.stringify(result) }],
      };
    }
    case "verify-mmr": {
      const bundleJson = String(safeArgs.bundleJson ?? "");
      const result = await verifyMmrTool(bundleJson);
      return {
        content: [{ type: "text", text: JSON.stringify(result) }],
      };
    }
    case "verify-mmr-consistency": {
      const bundleJson = String(safeArgs.bundleJson ?? "");
      const result = await verifyMmrConsistencyTool(bundleJson);
      return {
        content: [{ type: "text", text: JSON.stringify(result) }],
      };
    }
    default:
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify({ error: `Ferramenta MCP desconhecida: ${name}` }),
          },
        ],
      };
  }
}

const dynamicImport = new Function(
  "specifier",
  "return import(specifier);"
) as (specifier: string) => Promise<Record<string, any>>;

export async function createMcpServer(): Promise<any> {
  const { Server } = await dynamicImport("@modelcontextprotocol/sdk/server/index.js");
  const { CallToolRequestSchema, ListToolsRequestSchema } = await dynamicImport(
    "@modelcontextprotocol/sdk/types.js"
  );

  const server = new Server(
    {
      name: "@arkhe/mcp-server",
      version: "0.1.0",
    },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: MCP_TOOLS,
  }));

  server.setRequestHandler(
    CallToolRequestSchema,
    async (request: { params: { name: string; arguments?: Record<string, unknown> } }) =>
      handleToolCall(request.params.name, request.params.arguments)
  );

  return server;
}

export async function startServer(): Promise<void> {
  const { StdioServerTransport } = await dynamicImport(
    "@modelcontextprotocol/sdk/server/stdio.js"
  );
  const server = await createMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

if (require.main === module) {
  startServer().catch((err: unknown) => {
    console.error("Falha ao iniciar servidor MCP @arkhe/mcp-server:", err);
    process.exit(1);
  });
}
