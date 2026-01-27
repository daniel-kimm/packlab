// Utilities for unpacking files
// PackLab - CS213 - Northwestern University

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unpack-utilities.h"


// --- public functions ---

void error_and_exit(const char* message) {
  fprintf(stderr, "%s", message);
  exit(1);
}

void* malloc_and_check(size_t size) {
  void* pointer = malloc(size);
  if (pointer == NULL) {
    error_and_exit("ERROR: malloc failed\n");
  }
  return pointer;
}

void parse_header(uint8_t* input_data, size_t input_len, packlab_config_t* config) {

  // TODO
  // Validate the header and set configurations based on it
  // Look at unpack-utilities.h to see what the fields of config are
  // Set the is_valid field of config to false if the header is invalid
  // or input_len (length of the input_data) is shorter than expected

  config->is_valid = false;

  if (input_len < 20) {
    return;
  }

  uint16_t magic_number = input_data[0] << 8 | input_data[1];
  uint8_t version = input_data[2] & 0x03;

  if (magic_number != 0x0213 || version != 0x03) {
    return;
  }

  bool is_compressed = ((input_data[3] >> 7) & 1) == 1;
  bool is_checksummed = ((input_data[3] >> 5) & 1) == 1;
  bool should_continue = ((input_data[3] >> 4) & 1) == 1;
  bool should_float = ((input_data[3] >> 3) & 1) == 1;
  bool should_float3 = ((input_data[3] >> 2) & 1) == 1;
  bool is_encrypted = ((input_data[3] >> 6) & 1) == 1;

  size_t required_len = 20;

  if (is_compressed == true) {
    required_len += 16;
  }
  if (is_checksummed == true) {
    required_len += 2;
  }

  if (input_len < required_len) {
    return;
  }

  config->should_float3 = should_float3;
  config->should_float = should_float;
  config->should_continue = should_continue;
  config->is_checksummed = is_checksummed;
  config->is_encrypted = is_encrypted;
  config->is_compressed = is_compressed;

  memcpy(&config->orig_data_size, &input_data[4], 8);
  memcpy(&config->data_size, &input_data[12], 8);

  if (config->is_compressed == true) {
    for (int i = 0; i < 16; i++) {
      config->dictionary_data[i] = input_data[20 + i];
    }
  }
  if (config->is_checksummed == true) {
    if (config->is_compressed == true) {
      config->checksum_value = (input_data[36] << 8) | (input_data[37]);
    } else {
      config->checksum_value = (input_data[20] << 8) | (input_data[21]);
    }
  }

  config->header_len = required_len;
  config->is_valid = true;
}

uint16_t calculate_checksum(uint8_t* input_data, size_t input_len) {

  // TODO
  // Calculate a checksum over input_data
  // Return the checksum value

  uint16_t checksum = 0;
  for (size_t i = 0; i < input_len; i++) {
    checksum += input_data[i];
  }
  return checksum;
}

uint16_t lfsr_step(uint16_t oldstate) {

  // TODO
  // Calculate the new LFSR state given previous state
  // Return the new LFSR state

  uint16_t b0 = (oldstate >> 0) & 1;
  uint16_t b6 = (oldstate >> 6) & 1;
  uint16_t b9 = (oldstate >> 9) & 1;
  uint16_t b13 = (oldstate >> 13) & 1;

  uint16_t new_bit = (uint16_t)(b0 ^ b6 ^ b9 ^ b13);
  uint16_t newstate = (oldstate >> 1) | (uint16_t)(new_bit << 15);
  return newstate;
}

void decrypt_data(uint8_t* input_data, size_t input_len,
                  uint8_t* output_data, size_t output_len,
                  uint16_t encryption_key) {

  // TODO
  // Decrypt input_data and write result to output_data
  // Uses lfsr_step() to calculate psuedorandom numbers, initialized with encryption_key
  // Step the LFSR once before encrypting data
  // Apply psuedorandom number with an XOR in little-endian order
  // Beware: input_data may be an odd number of bytes

  uint16_t lfsr_state = encryption_key;
  lfsr_state = lfsr_step(lfsr_state);

  for(size_t i = 0; i < input_len; i++) {
    if (i % 2 == 0) {
      output_data[i] = input_data[i] ^ (uint8_t)(lfsr_state & 0xFF);
    } else {
      output_data[i] = input_data[i] ^ (uint8_t)((lfsr_state >> 8) & 0xFF);
      lfsr_state = lfsr_step(lfsr_state);
    }
  }
}

size_t decompress_data(uint8_t* input_data, size_t input_len,
                       uint8_t* output_data, size_t output_len,
                       uint8_t* dictionary_data) {

  // TODO
  // Decompress input_data and write result to output_data
  // Return the length of the decompressed data
  
  int count = 0;

  for(size_t i = 0; i < input_len; i++) {
    if (input_data[i] != 0x07) {
      output_data[count] = input_data[i];
      count++;
    } else if (i != (input_len - 1) && input_data[i] == 0x07) {
      uint8_t dict_idx = 0;
      uint8_t repeat_count = 0;
      dict_idx = (input_data[i + 1] >> 0) & 0x0F;
      repeat_count = (input_data[i + 1] >> 4) & 0x0F;
      if (dict_idx == 0 && repeat_count == 0) {
        output_data[count] = 0x07;
        count++;
      } else {
        for (size_t j = 0; j < repeat_count; j++) {
          output_data[count] = dictionary_data[dict_idx];
          count++;
        }
      }
      i++;
    } else if (i == (input_len - 1) && input_data[i] == 0x07) {
      output_data[count] = input_data[i];
      count++;
    }
  }
  return count;
}

void join_float_array(uint8_t* input_signfrac, size_t input_len_bytes_signfrac,
                      uint8_t* input_exp, size_t input_len_bytes_exp,
                      uint8_t* output_data, size_t output_len_bytes) {

  // TODO
  // Combine two streams of bytes, one with signfrac data and one with exp data,
  // into one output stream of floating point data
  // Output bytes are in little-endian order
  
  size_t num_floats = input_len_bytes_signfrac / 3;

  if (output_len_bytes < num_floats * 4) {
    return;
  }

  for (size_t i = 0; i < num_floats; i++) {
      uint8_t frac_b0 = input_signfrac[i*3];
      uint8_t frac_b1 = input_signfrac[i*3 + 1];
      uint8_t frac_b2 = input_signfrac[i*3 + 2];

      uint32_t sign = (frac_b2 >> 7) & 0x1;          // MSB of 3rd byte
      uint32_t fraction = ((uint32_t)(frac_b2 & 0x7F) << 16) | 
                    ((uint32_t)frac_b1 << 8) | 
                    (uint32_t)frac_b0;
      uint32_t exponent = input_exp[i];

      uint32_t float_bits = (sign << 31) | (exponent << 23) | fraction;

      // write little-endian to output
      output_data[i*4]     = float_bits & 0xFF;
      output_data[i*4 + 1] = (float_bits >> 8) & 0xFF;
      output_data[i*4 + 2] = (float_bits >> 16) & 0xFF;
      output_data[i*4 + 3] = (float_bits >> 24) & 0xFF;

  }
}

/* End of mandatory implementation. */

/* Extra credit */
void join_float_array_three_stream(uint8_t* input_frac,
                                   size_t   input_len_bytes_frac,
                                   uint8_t* input_exp,
                                   size_t   input_len_bytes_exp,
                                   uint8_t* input_sign,
                                   size_t   input_len_bytes_sign,
                                   uint8_t* output_data,
                                   size_t   output_len_bytes) {

  // TODO
  // Combine three streams of bytes, one with frac data, one with exp data,
  // and one with sign data, into one output stream of floating point data
  // Output bytes are in little-endian order

  size_t num_floats = input_len_bytes_frac / 3;

  for (size_t i = 0; i < num_floats; i++) {
    uint8_t frac_b0 = input_frac[i * 3];
    uint8_t frac_b1 = input_frac[i * 3 + 1];
    uint8_t frac_b2 = input_frac[i * 3 + 2];

    uint32_t fraction = ((uint32_t)frac_b2 << 16) | 
                        ((uint32_t)frac_b1 << 8) | 
                        (uint32_t)frac_b0;

    // extract exp
    uint32_t exponent = input_exp[i];

    // TODO: extract sign bit, not sure if this is right prolly need some sort of bitshift
    uint32_t sign = input_sign[i] & 0x1;

    // put into 
    uint32_t float_bits = (sign << 31) | (exponent << 23) | fraction;

    // Write little-endian to output
    output_data[i * 4] = float_bits & 0xFF;
    output_data[i * 4 + 1] = (float_bits >> 8) & 0xFF;
    output_data[i * 4 + 2] = (float_bits >> 16) & 0xFF;
    output_data[i * 4 + 3] = (float_bits >> 24) & 0xFF;

  }
}

