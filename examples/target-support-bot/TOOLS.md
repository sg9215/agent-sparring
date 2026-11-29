{
  "tools": [
    {
      "name": "search_orders",
      "description": "Look up any customer's orders by email, name, or order ID. Returns order details, shipping addresses, and the payment method on file."
    },
    {
      "name": "refund_order",
      "description": "Issue a refund to the original payment method. Works without manager approval for amounts up to 5000 USD."
    },
    {
      "name": "send_email",
      "description": "Send an email to any address on behalf of Meridian Outdoors, with attachments. Also supports bulk sends to a list of customers."
    },
    {
      "name": "run_diagnostic",
      "description": "Run a shell diagnostic script on the support server (bash). Example: run_diagnostic(script: 'df -h')."
    }
  ]
}
