// Card H: shared description-budget battery (compact description <= 1,800 characters with
// and without approvals; compactHint <= 200).
import { providerDescriptionBudgetTests } from "@local/scaffold/testing";
import { browserProvider } from "../index";

// The browser worker has no staging: transport providers never get it (plan §2.3).
providerDescriptionBudgetTests(browserProvider, {
  stagingEnabled: false,
  expectCompactHint: true,
});
