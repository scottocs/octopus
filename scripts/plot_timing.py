#!/usr/bin/env python3
"""
Simple script to plot broadcast, wait, and agreement time distribution
"""
import csv
import matplotlib.pyplot as plt
import sys

def plot_timing_data(csv_file):
    # Read data from CSV
    data_sn = []
    broadcast_time = []
    wait_time = []
    agreement_time = []
    
    with open(csv_file, 'r') as f:
        reader = csv.DictReader(f)
        for row in reader:
            data_sn.append(int(row['DataSN']))
            broadcast_time.append(float(row['BroadcastTime_ms']))
            wait_time.append(float(row['WaitTime_ms']))
            agreement_time.append(float(row['AgreementTime_ms']))
    
    if len(data_sn) == 0:
        print("No data found in CSV file")
        return
    
    # Create figure with 3 subplots
    fig, axes = plt.subplots(3, 1, figsize=(20, 10))
    fig.suptitle('Block Timing Distribution', fontsize=16)
    
    x = range(len(data_sn))  # Use indices as x-axis
    
    # Plot 1: Broadcast Time
    axes[0].plot(x, broadcast_time, marker='o', linestyle='-', linewidth=0.5, markersize=1)
    axes[0].set_ylabel('Broadcast Time (ms)', fontsize=12)
    axes[0].set_title('Broadcast Time per Block')
    axes[0].grid(True, alpha=0.3)
    
    # Plot 2: Wait Time
    axes[1].plot(x, wait_time, marker='s', linestyle='-', linewidth=0.5, markersize=1, color='orange')
    axes[1].set_ylabel('Wait Time (ms)', fontsize=12)
    axes[1].set_title('Wait Time per Block')
    axes[1].grid(True, alpha=0.3)
    
    # Plot 3: Agreement Time
    axes[2].plot(x, agreement_time, marker='^', linestyle='-', linewidth=0.5, markersize=1, color='green')
    axes[2].set_xlabel('Block Index', fontsize=12)
    axes[2].set_ylabel('Agreement Time (ms)', fontsize=12)
    axes[2].set_title('Agreement Time per Block')
    axes[2].grid(True, alpha=0.3)
    
    plt.tight_layout()
    
    # Save figure
    output_file = csv_file.replace('.csv', '_plot.png')
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    print(f"Plot saved to: {output_file}")
    
    # Also create a combined plot
    # plt.figure(figsize=(12, 6))
    # plt.plot(x, broadcast_time, label='Broadcast', marker='o', linestyle='-', linewidth=1, markersize=3)
    # plt.plot(x, wait_time, label='Wait', marker='s', linestyle='-', linewidth=1, markersize=3)
    # plt.plot(x, agreement_time, label='Agreement', marker='^', linestyle='-', linewidth=1, markersize=3)
    # plt.xlabel('Block Index', fontsize=12)
    # plt.ylabel('Time (ms)', fontsize=12)
    # plt.title('Block Timing Distribution - Combined View', fontsize=14)
    # plt.legend(fontsize=10)
    # plt.grid(True, alpha=0.3)
    
    # output_file_combined = csv_file.replace('.csv', '_combined.png')
    # plt.savefig(output_file_combined, dpi=300, bbox_inches='tight')
    # print(f"Combined plot saved to: {output_file_combined}")
    
    # Print statistics
    # print("\n=== Statistics ===")
    # print(f"Total blocks: {len(data_sn)}")
    # print(f"\nBroadcast Time:")
    # print(f"  Mean: {sum(broadcast_time)/len(broadcast_time):.2f} ms")
    # print(f"  Min: {min(broadcast_time):.2f} ms")
    # print(f"  Max: {max(broadcast_time):.2f} ms")
    # print(f"\nWait Time:")
    # print(f"  Mean: {sum(wait_time)/len(wait_time):.2f} ms")
    # print(f"  Min: {min(wait_time):.2f} ms")
    # print(f"  Max: {max(wait_time):.2f} ms")
    # print(f"\nAgreement Time:")
    # print(f"  Mean: {sum(agreement_time)/len(agreement_time):.2f} ms")
    # print(f"  Min: {min(agreement_time):.2f} ms")
    # print(f"  Max: {max(agreement_time):.2f} ms")

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Usage: python plot_timing.py <timing_data.csv>")
        sys.exit(1)
    
    csv_file = sys.argv[1]
    plot_timing_data(csv_file)
