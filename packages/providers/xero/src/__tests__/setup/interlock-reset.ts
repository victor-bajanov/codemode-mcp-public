// Global setup (vitest.config.ts `test.setupFiles`): the invoice interlock's
// holds are module-level, so every test starts with none (SEC-adj-xap §2 I-1).
import { beforeEach } from "vitest";
import { resetInvoiceInterlock } from "../../invoice-interlock";

beforeEach(() => {
  resetInvoiceInterlock();
});
