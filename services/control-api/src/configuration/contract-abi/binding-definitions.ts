import { z } from 'zod';
import { eventAbiItemSchema, functionAbiItemSchema } from '../contract-assets.js';
import { bindingMethodCatalogueSchema } from './method-contracts.js';
import { bindingEventCatalogueSchema } from './event-contracts.js';
import { MAX_ABI_ITEMS } from './limits.js';

export const bindingMethodDefinitionsSchema = bindingMethodCatalogueSchema.extend({
  definitions: z.array(functionAbiItemSchema).max(MAX_ABI_ITEMS).optional(),
});

export const bindingEventDefinitionsSchema = bindingEventCatalogueSchema.extend({
  definitions: z.array(eventAbiItemSchema).max(MAX_ABI_ITEMS).optional(),
});
