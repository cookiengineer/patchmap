package com.example;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class App {
    private static final Logger LOGGER = LoggerFactory.getLogger(App.class);

    private App() {
    }

    static String helper() {
        return "demo";
    }

    public static void main(String[] args) {
        LOGGER.info("patchmap Gradle example {}", helper());
    }
}
