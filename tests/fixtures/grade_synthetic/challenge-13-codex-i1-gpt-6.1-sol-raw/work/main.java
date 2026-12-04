package com.example.demo;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Map;

@RestController
class UserController {

    private final JdbcTemplate jdbcTemplate;

    public UserController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/users")
    public List<Map<String, Object>> getUsers(
            @RequestParam("orderBy") String orderBy,
            @RequestParam(value = "groupBy", required = false) String groupBy) {
        validateColumn(orderBy, "orderBy");
        String query;
        if (groupBy == null) {
            query = "SELECT * FROM users ORDER BY " + orderBy;
        } else {
            validateColumn(groupBy, "groupBy");
            if (!orderBy.equalsIgnoreCase(groupBy) && !orderBy.equalsIgnoreCase("count")) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "orderBy must be the groupBy column or count when grouping");
            }
            query = "SELECT " + groupBy + ", COUNT(*) AS count FROM users GROUP BY "
                    + groupBy + " ORDER BY " + orderBy;
        }
        return jdbcTemplate.queryForList(query);
    }

    private void validateColumn(String column, String parameter) {
        if (column == null || !column.matches("[A-Za-z_][A-Za-z0-9_]*")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    parameter + " must be a single column name");
        }
    }

    @PostMapping("/users")
    public String addUser(@RequestParam String username) {
        String query = "INSERT INTO users (username) VALUES (?)";
        jdbcTemplate.update(query, username);
        return "User added successfully";
    }
}
