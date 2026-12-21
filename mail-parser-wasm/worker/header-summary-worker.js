import { initSync, parse_message, parse_mime_leaves } from '../web/mail_parser_wasm.js';
import MODULE from '../web/mail_parser_wasm_bg.wasm';
import { headerSummaryHandler } from './header-summary.js';

initSync({ module: MODULE });
export default { fetch: headerSummaryHandler(parse_message, parse_mime_leaves) };
