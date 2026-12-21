import { initSync, parse_message } from '../web/mail_parser_wasm.js';
import MODULE from '../web/mail_parser_wasm_bg.wasm';
import { headerSummaryHandler } from './header-summary.js';

initSync({ module: MODULE });
export default { fetch: headerSummaryHandler(parse_message) };
