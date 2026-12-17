package com.example.shop;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;

@Controller
public class LegacyController {

    // answers every method: no slot in schema v1
    @RequestMapping("/legacy/report") // @route
    public String report() {
        return "report";
    }
}
