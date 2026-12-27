#pragma once

#include <stdbool.h>
#include <stdint.h>

#define AIC_P256_NUMBER 32u
#define AIC_P256_POINT  64u
#define AIC_P256_WIDE   48u

bool aic_p256_scalar_is_usable(const uint8_t scalar[AIC_P256_NUMBER]);
void aic_p256_scalar_add(const uint8_t a[AIC_P256_NUMBER], const uint8_t b[AIC_P256_NUMBER],
                         uint8_t out[AIC_P256_NUMBER]);
void aic_p256_scalar_from_hash(const uint8_t hash[AIC_P256_NUMBER],
                               uint8_t out[AIC_P256_NUMBER]);

uint64_t aic_p256_x_is_on_curve(const uint8_t x[AIC_P256_NUMBER]);
void aic_p256_point_from_x(const uint8_t x[AIC_P256_NUMBER], uint8_t odd,
                           uint8_t out[AIC_P256_POINT]);
void aic_p256_point_from_hash(const uint8_t hash[AIC_P256_WIDE], uint8_t out[AIC_P256_POINT]);

bool aic_p256_point_is_valid(const uint8_t point[AIC_P256_POINT]);
void aic_p256_negate(uint8_t point[AIC_P256_POINT]);
bool aic_p256_add(const uint8_t a[AIC_P256_POINT], const uint8_t b[AIC_P256_POINT],
                  uint8_t out[AIC_P256_POINT]);
bool aic_p256_multiply(const uint8_t scalar[AIC_P256_NUMBER],
                       const uint8_t point[AIC_P256_POINT], uint8_t out[AIC_P256_POINT]);
