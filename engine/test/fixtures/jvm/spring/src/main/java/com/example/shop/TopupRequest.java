package com.example.shop;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;

public record TopupRequest(@Positive Long amount, @NotBlank String requestId) {
}
