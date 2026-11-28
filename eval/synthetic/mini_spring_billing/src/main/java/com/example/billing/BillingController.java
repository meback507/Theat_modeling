package com.example.billing;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/billing")
public class BillingController {

    @PermitAll
    @GetMapping("/health")
    public String health() {
        return "ok";
    }

    @PreAuthorize("isAuthenticated()")
    @GetMapping("/invoices/{invoiceId}")
    public String getInvoice(Object stmt, String invoiceId) {
        // Synthetic unsafe native query fixture for static AST/rule evaluation only
        return stmt.executeQuery("SELECT * FROM invoices WHERE id = '" + invoiceId + "'");
    }
}
