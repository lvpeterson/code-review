package com.example;

import jakarta.persistence.EntityManager;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final EntityManager em;

    public ApiController(EntityManager em) {
        this.em = em;
    }

    @GetMapping("/audit")
    public List<?> audit(@RequestHeader("X-Actor") String actor) {
        return em.createNativeQuery("SELECT * FROM audit WHERE actor = '" + actor + "'")
                .getResultList();
    }
}
