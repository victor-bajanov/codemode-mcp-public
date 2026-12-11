// The item-group grammar `group:"<JSON-escaped key>" <text>` (the papers-please
// contract's item-group.ts, 0.5.0). The scaffold carries the one local copy
// (its text dialog renders grouped items); its vectors test lives here,
// __tests__/item-group.test.ts.
export {
  ITEM_GROUP_PREFIX,
  ITEM_GROUP_KEY_MAX,
  ITEM_GROUP_ITEM_MAX,
  groupedItem,
  parseGroupedItem,
} from "@local/scaffold";
