# Preview and apply a node rename

![Four steps for a draft rename, from reading the graph to reviewing a diff, confirming a plan, and checking the saved draft.](assets/workflow.png)

The graph test uses **Order Webhook**, **Triage Agent**, and **Canvas Note**. Its assertions cover literal-expression rewrites and unchanged note text. The MCP calls below use that same rename with the receipt sequence from a separate WireMock mutation acceptance case. Use an inactive draft on a disposable or staging instance, substitute your own instance alias and workflow ID, and keep the same MCP server session throughout. [Graph fixture and assertions](../crates/n8n-graph/src/lib.rs) · [Receipt acceptance case](../tests/wiremock_n8n/u01_u18_acceptance.rs)

## 1. Inspect the draft

Call `n8n_workflows` with `{"action":"get","instance":"staging","workflowId":"<draft-id>"}`. Check the graph and draft and active version fields before proceeding. Use the profile set by the operator. The `read-only` profile rejects the mutation preview in step 2.

## 2. Preview the rename

Call `n8n_mutate_nodes` with these arguments.

```json
{
  "instance": "staging",
  "workflowId": "<draft-id>",
  "mode": "preview",
  "operations": [
    {
      "op": "rename_node",
      "old_name": "Order Webhook",
      "new_name": "Verified Intake Webhook"
    }
  ]
}
```

Review the `preview` response, including `data.planId`, `data.expectedVersionHash`, `data.mutationPlan`, and `data.validationReport`. The fixture demonstrates the following expression edit in **Triage Agent**.

```diff
- ={{ $('Order Webhook').item.json.body.summary }}
+ ={{ $('Verified Intake Webhook').item.json.body.summary }}
```

The fixture also checks the renamed connection and pin-data keys and preserves plain text in **Canvas Note**. Dynamic node-name lookups can block an otherwise straightforward rename. [Graph rename test](../crates/n8n-graph/src/lib.rs)

## 3. Review and issue the receipt

Show the exact plan and diff to the operator. After they approve, call `n8n_workflows` with `{"action":"confirm_plan","instance":"staging","planId":"<preview-plan-id>"}`. The response includes `data.approvalReceipt` and `data.expiresAt`. Keep the receipt inside the approval exchange and apply it once with the same principal, target, version hash, and operations. The receipt is required for this R2 edit in `production-guarded`. [Approval model](APPROVAL_MODEL.md)

## 4. Apply the reviewed plan and check the saved draft

Call `n8n_mutate_nodes` again with the same `operations`, `instance`, and `workflowId`. Set `mode` to `apply` and add `expectedVersionHash` from the preview and `approvalReceipt` from confirmation.

Check `status`, `verification`, `versionAfter`, and `activeVersionId`. Compare the saved node and expression with the reviewed change. The response may include `data.snapshotId` if snapshot capture succeeded. If the draft has drifted, inspect it and review a fresh preview before attempting the edit again. Publishing requires a separate gated operation. [Graph mutation handler](../crates/n8n-mcp-server/src/tools/graph_ops.rs) · [Operations runbook](OPERATIONS.md)
