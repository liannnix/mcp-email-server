"""Tests for performance optimizations"""

import asyncio
import time
from datetime import datetime, timedelta

import pytest

from mcp_email_server.config import EmailServer
from mcp_email_server.emails.classic import EmailClient


@pytest.mark.performance
@pytest.mark.asyncio
async def test_connection_pool_reuse():
    """Test that connection pool reuses connections"""
    # This test requires actual IMAP server configuration
    pytest.skip("Requires actual IMAP server configuration")

    # Setup test server config
    server_config = EmailServer(
        host="imap.example.com",
        port=993,
        user_name="test@example.com",
        password="password",
        use_ssl=True,
        verify_ssl=False,
    )

    client = EmailClient(server_config)

    # Test multiple connections
    start_time = time.time()

    for _ in range(5):
        async with client.imap_connection("INBOX") as imap:
            response = await imap.noop()
            assert response.result == "OK"

    end_time = time.time()

    # With connection pool, subsequent connections should be faster
    assert end_time - start_time < 10.0  # Should complete within 10 seconds

    await client.close()


@pytest.mark.performance
@pytest.mark.asyncio
async def test_parallel_folder_processing():
    """Test parallel folder processing performance"""
    # This test requires actual IMAP server with multiple folders
    pytest.skip("Requires actual IMAP server with multiple folders")

    # Setup test server config
    server_config = EmailServer(
        host="imap.example.com",
        port=993,
        user_name="test@example.com",
        password="password",
        use_ssl=True,
        verify_ssl=False,
    )

    client = EmailClient(server_config)

    # Get list of folders
    folders = await client.list_folders("*")
    selectable_folders = [folder["name"] for folder in folders if folder.get("can_select", True)][
        :3
    ]  # Test with first 3 folders

    # Test sequential processing
    start_time_seq = time.time()

    for folder_name in selectable_folders:
        async with client.imap_connection(folder_name) as imap:
            response = await imap.noop()
            assert response.result == "OK"

    end_time_seq = time.time()
    sequential_time = end_time_seq - start_time_seq

    # Test with parallel processing enabled
    client.performance_config.parallel_processing_enabled = True

    start_time_par = time.time()

    # Use parallel processor directly
    from mcp_email_server.emails.parallel import ParallelFolderProcessor

    processor = ParallelFolderProcessor(max_concurrent=3)

    async def test_folder_connection(folder_name):
        async with client.imap_connection(folder_name) as imap:
            response = await imap.noop()
            return response.result == "OK"

    results = await processor.process_folders_parallel(selectable_folders, test_folder_connection)

    end_time_par = time.time()
    parallel_time = end_time_par - start_time_par

    # Parallel should be faster than sequential for multiple folders
    assert parallel_time < sequential_time * 1.5  # Allow some overhead

    # All results should be successful
    assert all(result is True for result in results if not isinstance(result, Exception))

    await client.close()


@pytest.mark.performance
@pytest.mark.asyncio
async def test_metadata_batch_performance():
    """Test metadata batch retrieval performance"""
    pytest.skip("Requires actual IMAP server with emails")

    # Setup test server config
    server_config = EmailServer(
        host="imap.example.com",
        port=993,
        user_name="test@example.com",
        password="password",
        use_ssl=True,
        verify_ssl=False,
    )

    client = EmailClient(server_config)

    # Test different batch sizes
    batch_sizes = [10, 25, 50]

    for batch_size in batch_sizes:
        start_time = time.time()

        async with client.imap_connection("INBOX") as imap:
            # Search for recent emails
            since_date = (datetime.now() - timedelta(days=7)).strftime("%d-%b-%Y")
            response, messages = await imap.uid_search("SINCE", since_date)

            if response.result == "OK" and messages[0]:
                # Get metadata for first batch
                uids = messages[0].split()[:batch_size]

                metadata_results = []
                for uid in uids:
                    metadata = await client._get_email_metadata(imap, uid.decode())
                    if metadata:
                        metadata_results.append(metadata)

        end_time = time.time()
        execution_time = end_time - start_time

        # Larger batches should be more efficient per email
        if batch_size > 10:
            time_per_email = execution_time / len(metadata_results)
            assert time_per_email < 2.0  # Less than 2 seconds per email

    await client.close()


@pytest.mark.performance
@pytest.mark.asyncio
async def test_connection_pool_configuration():
    """Test different connection pool configurations"""
    pytest.skip("Requires actual IMAP server")

    # Test different pool sizes
    for max_connections in [1, 3, 5]:
        server_config = EmailServer(
            host="imap.example.com",
            port=993,
            user_name="test@example.com",
            password="password",
            use_ssl=True,
            verify_ssl=False,
        )

        client = EmailClient(server_config)
        client.performance_config.max_imap_connections = max_connections

        start_time = time.time()

        # Create multiple connections concurrently
        tasks = []
        for _ in range(max_connections * 2):  # More tasks than connections
            task = asyncio.create_task(client._test_connection())
            tasks.append(task)

        results = await asyncio.gather(*tasks, return_exceptions=True)
        end_time = time.time()

        # Should complete without errors
        assert not any(isinstance(result, Exception) for result in results)

        # Should complete within reasonable time
        assert end_time - start_time < 30.0

        await client.close()


@pytest.mark.performance
@pytest.mark.asyncio
async def test_timeout_handling():
    """Test timeout handling in parallel processing"""
    pytest.skip("Requires specific test setup")

    from mcp_email_server.emails.parallel import ParallelFolderProcessor

    processor = ParallelFolderProcessor(max_concurrent=2)

    async def slow_operation(folder_name):
        await asyncio.sleep(5)  # Simulate slow operation
        return f"processed_{folder_name}"

    # Test with timeout
    results = await processor.process_with_timeout(["folder1", "folder2"], slow_operation, timeout=2.0)

    # Should get timeout errors
    assert any(isinstance(result, TimeoutError) for result in results)


@pytest.mark.performance
@pytest.mark.asyncio
async def test_error_handling_in_parallel():
    """Test error handling in parallel processing"""
    from mcp_email_server.emails.parallel import ParallelFolderProcessor

    processor = ParallelFolderProcessor(max_concurrent=3)

    async def failing_operation(folder_name):
        if folder_name == "fail_folder":
            raise ValueError("Test error")
        return f"success_{folder_name}"

    folders = ["folder1", "fail_folder", "folder2"]
    results = await processor.process_folders_parallel(folders, failing_operation)

    # Should have both successes and failures
    assert any(result == "success_folder1" for result in results)
    assert any(result == "success_folder2" for result in results)
    assert any(isinstance(result, ValueError) for result in results)
