import { setupProvider } from "@local/scaffold";
import { browserProvider } from "@local/providers-browser";

export const {
  McpAgent: BrowserMCP,
  TokenBrokerDO: BrowserTokenBroker,
  default: OAuthHandler,
} = setupProvider(browserProvider);
export default OAuthHandler;
