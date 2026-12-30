package com.example.shop;

import org.springframework.web.bind.annotation.*;

@RestController
public class BrokenController {
  @GetMapping("/broken")
  public String broken( { return "x"; }
}
