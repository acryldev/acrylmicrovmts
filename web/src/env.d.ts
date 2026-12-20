declare module "*?raw" {
  const content: string;
  export default content;
}

interface Window {
  acrylDesktop?: {
    setAgentAccess(enabled: boolean): Promise<{ agentAccess: boolean; isolation: { mode: "microvm" | "process"; reason?: string } }>;
  };
}
