package com.poly.lab3.controller;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class MyController {

    @GetMapping({"/", "/poly/url0"})
    public String method0(Model model) {
        model.addAttribute("message", "/poly/url0 => method0() - Truy cập tự do"); // [cite: 486]
        return "page";
    }

    @PreAuthorize("isAuthenticated()") // Yêu cầu đăng nhập [cite: 487]
    @GetMapping("/poly/url1")
    public String method1(Model model) {
        model.addAttribute("message", "/poly/url1 => method1() - Đã đăng nhập"); // [cite: 489]
        return "page";
    }

    @PreAuthorize("hasRole('USER')") // [cite: 490]
    @GetMapping("/poly/url2")
    public String method2(Model model) {
        model.addAttribute("message", "URL 2 - Chỉ dành cho USER");
        return "page";
    }

    @PreAuthorize("hasRole('ADMIN')") // [cite: 491]
    @GetMapping("/poly/url3")
    public String method3(Model model) {
        model.addAttribute("message", "URL 3 - Chỉ dành cho ADMIN");
        return "page";
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')") // [cite: 492]
    @GetMapping("/poly/url4")
    public String method4(Model model) {
        model.addAttribute("message", "URL 4 - Dành cho USER hoặc ADMIN");
        return "page";
    }
}