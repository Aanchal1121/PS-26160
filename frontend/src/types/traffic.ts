export interface FlowRecord {
  flow_id: string;
  src_ip?: string | null;
  dst_ip?: string | null;
  ip_version?: number | null;
  protocol: string;
  src_port?: number | null;
  dst_port?: number | null;
  packet_count: number;
  byte_count: number;
  first_timestamp?: string | null;
  last_timestamp?: string | null;
  duration_seconds: number;
  mean_packet_size: number;
  min_packet_size: number;
  max_packet_size: number;
  mean_iat_seconds?: number | null;
  esp_spi_values: string[];
  ah_spi_values: string[];
}

export interface TimelineBucket {
  bucket_index: number;
  offset_seconds: number;
  timestamp?: string | null;
  total_packets: number;
  total_bytes: number;
  ike_packets: number;
  esp_packets: number;
  ah_packets: number;
  other_packets: number;
}

export interface TrafficSummary {
  analysis_id: string;
  total_packets: number;
  total_bytes: number;
  duration_seconds: number;
  first_timestamp?: string | null;
  last_timestamp?: string | null;
  ip_versions: string[];
  source_ips: string[];
  destination_ips: string[];
  protocol_counts: Record<string, number>;
  packet_size_stats: Record<string, number>;
  iat_stats: Record<string, number>;
  flows: FlowRecord[];
  timeline: TimelineBucket[];
}
